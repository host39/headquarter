import { Button } from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Problem } from "@web/components/Form/Problem";
import { useAsync } from "@web/hooks/useAsync";
import type { FC, ReactNode } from "react";

type ConfirmProps = {
  title: string;
  /** The button that does it, for example "Delete". */
  action: string;
  children: ReactNode;
  onConfirm: () => Promise<unknown>;
  onClose: () => void;
};

/** Asks before something that cannot be undone. */
export const Confirm: FC<ConfirmProps> = ({ title, action, children, onConfirm, onClose }) => {
  const { busy, problem, run } = useAsync();
  return (
    <Dialog
      title={title}
      onClose={onClose}
      onSubmit={() =>
        void run(async () => {
          await onConfirm();
          onClose();
        })
      }
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="danger" disabled={busy}>
            {action}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <div>{children}</div>
        <Problem text={problem} />
      </div>
    </Dialog>
  );
};
