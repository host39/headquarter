import { expect, rstest, test } from "@rstest/core";
import { describe } from "@web/api/client";
import { resetPassword } from "@web/auth/account";

test.each([
  "Password enrollment would remove your last second factor. Use a remaining sign-in method or contact your administrator.",
  "You do not have permission to do this.",
])("reports the server's reason for refusing a password link", async (message) => {
  const request = rstest
    .spyOn(globalThis, "fetch")
    .mockResolvedValue(Response.json({ code: "FORBIDDEN", error: message }, { status: 403 }));
  try {
    const refusal: unknown = await resetPassword("d08e3402-6277-4e51-95f5-b66f309b2657").catch(
      (error: unknown) => error
    );
    expect(refusal).toMatchObject({ status: 403, code: "FORBIDDEN" });
    expect(describe(refusal)).toBe(message);
  } finally {
    request.mockRestore();
  }
});
