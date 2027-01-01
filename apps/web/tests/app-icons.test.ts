import { expect, rs, test } from "@rstest/core";
import { fetchIcon, fetchPublicApps } from "@web/api/apps";
import { getToken, setToken } from "@web/auth/token";

test("public apps and icons use anonymous requests while private icons use their captured session", async () => {
  const original = getToken();
  const fetch = rs.spyOn(globalThis, "fetch").mockImplementation(async (path, options) => {
    const bearer = new Headers(options?.headers).get("Authorization");
    if (path === "/api/v1/apps") {
      expect(bearer).toBeNull();
      expect(options?.credentials).toBe("omit");
      expect(options?.cache).toBe("no-store");
      return Response.json({ items: [], total: 0 });
    }
    expect(options?.cache).toBe("no-store");
    return new Response(bearer ?? "anonymous");
  });
  try {
    setToken("active-session");
    const { signal } = new AbortController();
    const path = "/api/v1/apps/notes/icon";
    expect(await fetchPublicApps(signal)).toEqual([]);
    const publicIcon = await fetchIcon(path, { anonymous: true, signal });
    const privateIcon = await fetchIcon(path, { session: "captured-session", signal });
    expect(await publicIcon.text()).toBe("anonymous");
    expect(await privateIcon.text()).toBe("Bearer captured-session");
  } finally {
    setToken(original);
    fetch.mockRestore();
  }
});
