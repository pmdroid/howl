import type { ComponentProps } from "react"
import { cn } from "./cn"

function Input({ className, type, ...props }: ComponentProps<"input">) {
  return <input type={type} data-slot="input" className={cn(
    "h-9 min-w-0 w-full rounded-lg border border-input bg-background px-2.5 text-base text-foreground outline-none transition-colors placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-50 aria-invalid:border-destructive md:text-sm",
    className,
  )} {...props} />
}

export { Input }
