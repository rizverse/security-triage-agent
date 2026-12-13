DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
        RAISE EXCEPTION 'pgvector is not enabled in the current database';
    END IF;
END;
$$;

SELECT extname FROM pg_extension;
