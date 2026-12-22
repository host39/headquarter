import type { ButtonHTMLAttributes, FC, ReactNode } from "react";
import { Link } from "react-router-dom";

type Look = {
  variant?: "primary" | "secondary" | "danger";
  small?: boolean;
};

const VARIANT_CLASSES = {
  primary: "border-accent bg-accent text-on-accent hover:border-accent-hover hover:bg-accent-hover",
  secondary: "border-line bg-surface text-fg hover:bg-neutral-tint",
  danger: "border-down bg-down text-on-accent hover:opacity-90",
};

function classes({ variant = "secondary", small }: Look, className = ""): string {
  const size = small
    ? "h-11 px-3 text-sm md:h-[30px] md:px-2.5 md:text-[13px]"
    : "h-11 px-4 text-sm md:h-9";
  return `inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-60 ${size} ${VARIANT_CLASSES[variant]} ${className}`;
}

type ButtonProps = Look & ButtonHTMLAttributes<HTMLButtonElement>;

export const Button: FC<ButtonProps> = ({
  variant,
  small,
  className,
  type = "button",
  ...rest
}) => <button type={type} className={classes({ variant, small }, className)} {...rest} />;

type ButtonLinkProps = Look & { to: string; className?: string; children: ReactNode };

export const ButtonLink: FC<ButtonLinkProps> = ({ variant, small, className, to, children }) => (
  <Link to={to} className={classes({ variant, small }, className)}>
    {children}
  </Link>
);
