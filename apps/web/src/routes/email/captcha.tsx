import "altcha/external";
import "altcha/altcha.css";
import { authRoutes } from "@rsauth/contracts";
import { type FC, useEffect, useRef } from "react";

globalThis.$altcha.algorithms.set(
  "PBKDF2/SHA-256",
  () => new Worker(new URL("altcha/workers/pbkdf2", import.meta.url), { type: "module" })
);

export const Captcha: FC<{ onAnswer: (answer?: string) => void }> = ({ onAnswer }) => {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const container = host.current;
    if (!container) return;
    const widget = document.createElement("altcha-widget");
    widget.setAttribute("challenge", `/api${authRoutes.emailCaptcha}`);
    widget.setAttribute("name", "captcha");
    const verified = (event: Event) =>
      onAnswer((event as CustomEvent<{ payload: string }>).detail.payload);
    const clear = (event: Event) => {
      if ((event as CustomEvent<{ state: string }>).detail.state !== "verified") {
        onAnswer(undefined);
      }
    };
    widget.addEventListener("verified", verified);
    widget.addEventListener("statechange", clear);
    container.append(widget);
    return () => {
      widget.removeEventListener("verified", verified);
      widget.removeEventListener("statechange", clear);
      widget.remove();
    };
  }, [onAnswer]);

  return <div ref={host} />;
};
