import { type FC, type ReactNode, useEffect, useId, useRef } from "react";
import { LuX } from "react-icons/lu";

type DialogProps = {
  title: string;
  /** Shown before the title, such as an app's icon. */
  icon?: ReactNode;
  /** Shown under the title. */
  note?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
  /** Makes the dialog a form that is sent with this. */
  onSubmit?: () => void;
};

/** A dialog that is open while it is rendered; a sheet from the bottom on a phone. */
export const Dialog: FC<DialogProps> = ({
  title,
  icon,
  note,
  onClose,
  children,
  footer,
  wide,
  onSubmit,
}) => {
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    // Typing or answering comes first, not the button that closes the dialog.
    element?.querySelector<HTMLElement>("[data-body] :is(input, select), footer button")?.focus();
    return () => element?.close();
  }, []);

  const body = (
    <>
      <div data-body className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
        {children}
      </div>
      {footer && (
        <footer className="flex flex-wrap justify-end gap-2 border-t border-divider bg-raised px-5 py-3.5 max-md:*:flex-1">
          {footer}
        </footer>
      )}
    </>
  );

  return (
    <dialog
      ref={dialog}
      aria-labelledby={heading}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      className={`mx-auto mt-auto mb-0 w-full max-w-none overflow-hidden rounded-t-2xl border border-line bg-surface p-0 text-fg shadow-xl backdrop:bg-[#23303a]/45 md:my-auto md:rounded-2xl ${wide ? "md:max-w-3xl" : "md:max-w-lg"}`}
    >
      <div className="flex max-h-[92dvh] flex-col md:max-h-[85dvh]">
        <header className="flex items-center gap-3 border-b border-divider px-5 py-3.5">
          {icon}
          <div className="min-w-0 flex-1">
            <h2 id={heading} className="font-heading text-lg font-semibold break-words">
              {title}
            </h2>
            {note && <div className="text-[13px] break-words text-muted">{note}</div>}
          </div>
          <button type="button" className="icon-button -mr-2" aria-label="Close" onClick={onClose}>
            <LuX aria-hidden />
          </button>
        </header>
        {onSubmit ? (
          <form
            className="flex min-h-0 flex-1 flex-col"
            onSubmit={(event) => {
              event.preventDefault();
              onSubmit();
            }}
          >
            {body}
          </form>
        ) : (
          body
        )}
      </div>
    </dialog>
  );
};
