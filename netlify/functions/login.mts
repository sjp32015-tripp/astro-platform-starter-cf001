import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import * as crypto from "crypto";

function hashPassword(password: string): string {
  return crypto.createHash("sha256").update(password).digest("hex");
}

export default async (req: Request, context: Context) => {
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  try {
    const formData = await req.formData();
    const email = formData.get("email")?.toString().toLowerCase().trim();
    const password = formData.get("password")?.toString();

    if (!email || !password) {
      return new Response(
        JSON.stringify({ error: "Email and password are required" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    const membersStore = getStore("members");
    const member = await membersStore.get(email, { type: "json" });

    if (!member || member.passwordHash !== hashPassword(password)) {
      return new Response(
        JSON.stringify({ error: "Invalid email or password" }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      );
    }

    if (member.status !== "active") {
      return new Response(
        JSON.stringify({ error: "Account is inactive" }),
        { status: 403, headers: { "Content-Type": "application/json" } }
      );
    }

    const sessionToken = crypto.randomUUID();
    const session = {
      userId: member.id,
      email: member.email,
      membershipType: member.membershipType,
      expiresAt: Date.now() + 30 * 24 * 60 * 60 * 1000,
    };

    const sessionsStore = getStore("sessions");
    await sessionsStore.setJSON(sessionToken, session);

    const redirectUrl = member.membershipType === "basic" ? "/community-hub" : "/members";

    return new Response(null, {
      status: 302,
      headers: {
        Location: redirectUrl,
        "Set-Cookie": `session=${sessionToken}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${30 * 24 * 60 * 60}`,
      },
    });
  } catch (error) {
    console.error("Login error:", error);
    return new Response(
      JSON.stringify({ error: "Login failed. Please try again." }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
};

export const config: Config = {
  path: "/api/login",
};
