import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";

export default async (req: Request, context: Context) => {
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  try {
    const cookies = req.headers.get("cookie");
    
    if (cookies) {
      const sessionMatch = cookies.match(/session=([^;]+)/);
      if (sessionMatch) {
        const sessionToken = sessionMatch[1];
        const sessionsStore = getStore("sessions");
        await sessionsStore.delete(sessionToken);
      }

      const adminSessionMatch = cookies.match(/admin_session=([^;]+)/);
      if (adminSessionMatch) {
        const adminToken = adminSessionMatch[1];
        const sessionsStore = getStore("sessions");
        await sessionsStore.delete(`admin_${adminToken}`);
      }
    }

    return new Response(null, {
      status: 302,
      headers: {
        Location: "/",
        "Set-Cookie": [
          "session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
          "admin_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        ].join(", "),
      },
    });
  } catch (error) {
    console.error("Logout error:", error);
    return new Response(null, {
      status: 302,
      headers: { Location: "/" },
    });
  }
};

export const config: Config = {
  path: "/api/logout",
};
