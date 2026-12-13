"""Check the configured database without exposing the connection string."""

from sqlalchemy import text

from app.asyncio_compat import run_async
from app.config import Settings
from app.db.session import trace_engine
from app.observability.redaction import Redactor


async def check_db(settings: Settings) -> None:
    """Print the version, vector extension, and visible tables."""
    url = settings.migration_url
    if url is None:
        raise RuntimeError("DATABASE_URL_DIRECT or DATABASE_URL is required")
    engine = trace_engine(url.get_secret_value())
    try:
        async with engine.connect() as conn:
            version = await conn.scalar(text("SHOW server_version"))
            extensions = (
                await conn.scalars(text("SELECT extname FROM pg_extension ORDER BY extname"))
            ).all()
            tables = (
                await conn.scalars(
                    text(
                        "SELECT schemaname || '.' || tablename FROM pg_tables "
                        "WHERE schemaname = ANY(current_schemas(false)) ORDER BY 1"
                    )
                )
            ).all()
            print("Connection: postgresql://***")
            print("Server version:", version)
            print("Installed extensions:", ", ".join(extensions) or "(none)")
            print("Tables:", ", ".join(tables) or "(none)")
            if "vector" not in extensions:
                raise RuntimeError("The vector extension is missing")
    finally:
        await engine.dispose()


def main() -> None:
    """Run the database checks and display only redacted diagnostics."""
    try:
        run_async(check_db(Settings()))
    except Exception as error:
        safe = Redactor().text(str(error))
        print(f"Database check failed ({type(error).__name__}): {safe}")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
