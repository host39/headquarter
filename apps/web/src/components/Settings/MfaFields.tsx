import type { AccessTokenChoice, TotpSetupResponse } from "@rsauth/contracts";
import { QrCode } from "@web/components/Device/QrCode";
import { Select } from "@web/components/Form/Controls";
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
