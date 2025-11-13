import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";

export default async (req: Request, context: Context) => {
  if (req.method !== "GET") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  try {
    const cookies = req.headers.get("cookie");
    if (!cookies) {
      return new Response(JSON.stringify({ error: "No session found" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }

    const sessionMatch = cookies.match(/session=([^;]+)/);
    if (!sessionMatch) {
      return new Response(JSON.stringify({ error: "No session found" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }

    const sessionToken = sessionMatch[1];
    const sessionsStore = getStore("sessions");
    const session = await sessionsStore.get(sessionToken, { type: "json" });

    if (!session || session.expiresAt < Date.now()) {
      return new Response(JSON.stringify({ error: "Session expired" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }

    const membersStore = getStore("members");
    const member = await membersStore.get(session.email, { type: "json" });

    if (!member || member.status !== "active") {
      return new Response(JSON.stringify({ error: "Invalid member" }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response(
      JSON.stringify({
        userId: session.userId,
        email: session.email,
        name: member.name,
        membershipType: session.membershipType,
      }),
      {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }
    );
  } catch (error) {
    console.error("Session verification error:", error);
    return new Response(JSON.stringify({ error: "Verification failed" }), {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  }
};

export const config: Config = {
  path: "/api/verify-session",
};
