import type { FormEvent } from "react";

/** Reads the named fields of the form that was sent. */
export function formValues(event: FormEvent<HTMLFormElement>): (name: string) => string {
  event.preventDefault();
  const data = new FormData(event.currentTarget);
  return (name) => String(data.get(name) ?? "");
}
