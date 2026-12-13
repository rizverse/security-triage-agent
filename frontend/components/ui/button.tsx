import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";

// shadcn/ui Button pattern with variants mapped to the dashboard theme.
export const buttonVariants = cva("button", {
  variants: {
    variant: {
      primary: "button-primary",
      outline: "button-outline",
      quiet: "button-quiet",
    },
  },
  defaultVariants: { variant: "outline" },
});

type ButtonProps = ComponentProps<"button"> & VariantProps<typeof buttonVariants>;

export function Button({ variant, className, type = "button", ...props }: ButtonProps) {
  return <button data-slot="button" className={buttonVariants({ variant, className })} type={type} {...props} />;
}
