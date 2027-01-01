import type { AccessTokenChoice, TotpSetupResponse } from "@rsauth/contracts";
import { Button } from "@web/components/Button/Button";
import { QrCode } from "@web/components/Device/QrCode";
import { Field, Select } from "@web/components/Form/Controls";
import type { FC } from "react";

export const AuthenticatorSetup: FC<{ setup: TotpSetupResponse }> = ({ setup }) => (
  <>
    <p>Scan this QR code in your authenticator app, or enter the setup key manually.</p>
    <div className="flex flex-wrap items-center gap-4">
      <QrCode label="Authenticator Setup QR Code" text={setup.uri} />
      <div className="min-w-0">
        <p className="field-label">Setup Key</p>
        <code className="select-all break-all text-sm">{setup.secret}</code>
      </div>
    </div>
  </>
);

export const FactorCode: FC<{ value: string; onChange: (value: string) => void }> = ({
  value,
  onChange,
}) => (
  <Field
    label="Authenticator Or Recovery Code"
    autoComplete="one-time-code"
    autoCapitalize="none"
    spellCheck={false}
    required
    value={value}
    onChange={(event) => onChange(event.currentTarget.value)}
  />
);

export const FactorButtons: FC<{
  busy: boolean;
  blocked: boolean;
  showKey: boolean;
  showSubmit: boolean;
  submitLabel: string;
  variant: "primary" | "danger";
  onKey: () => void;
  onClose: () => void;
  cancelLabel?: string;
}> = ({
  busy,
  blocked,
  showKey,
  showSubmit,
  submitLabel,
  variant,
  onKey,
  onClose,
  cancelLabel = "Cancel",
}) => (
  <>
    <Button disabled={busy} onClick={onClose}>
      {cancelLabel}
    </Button>
    {showKey && (
      <Button
        variant={showSubmit ? "secondary" : "primary"}
        disabled={busy || blocked}
        onClick={onKey}
      >
        Use Passkey Or Security Key
      </Button>
    )}
    {showSubmit && (
      <Button type="submit" variant={variant} disabled={busy || blocked}>
        {submitLabel}
      </Button>
    )}
  </>
);

type FactorImpactProps = {
  chooseTokens: boolean;
  choice: AccessTokenChoice | "";
  onChange: (choice: AccessTokenChoice | "") => void;
};

export const FactorImpact: FC<FactorImpactProps> = ({ chooseTokens, choice, onChange }) => (
  <>
    <p>
      This signs you out on other devices.
      {!chooseTokens && " Programs using personal access tokens will need new tokens."}
    </p>
    {chooseTokens && (
      <Select
        label="Personal Access Tokens"
        value={choice}
        options={[
          ["", "Choose What Happens"],
          ["end", "Revoke Existing Tokens"],
          ["keep", "Keep Existing Tokens"],
        ]}
        onChange={onChange}
      />
    )}
  </>
);
