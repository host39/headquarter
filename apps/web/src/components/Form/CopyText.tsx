import { Button } from "@web/components/Button/Button";
import { Field } from "@web/components/Form/Controls";
import { copy } from "@web/lib/copy";
import type { FC } from "react";
import { LuCopy } from "react-icons/lu";

/** Something to copy. It can also be selected by hand where the browser refuses to copy. */
export const CopyText: FC<{ label: string; text: string }> = ({ label, text }) => (
  <div className="flex items-end gap-2">
    <div className="min-w-0 flex-1">
      <Field
        label={label}
        value={text}
        readOnly
        onFocus={(event) => event.currentTarget.select()}
      />
    </div>
    <Button onClick={() => copy(text)}>
      <LuCopy aria-hidden />
      Copy
    </Button>
  </div>
);
