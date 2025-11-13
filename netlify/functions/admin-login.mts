import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import * as crypto from "crypto";

export default async (req: Request, context: Context) => {
  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  try {
    const formData = await req.formData();
    const password = formData.get("password")?.toString();

    if (!password) {
      return new Response(
        JSON.stringify({ error: "Password is required" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    if (password !== "powers32015#") {
      return new Response(
        JSON.stringify({ error: "Invalid password" }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      );
    }

    const adminToken = crypto.randomUUID();
    const adminSession = {
      role: "admin",
      expiresAt: Date.now() + 8 * 60 * 60 * 1000,
    };

    const sessionsStore = getStore("sessions");
    await sessionsStore.setJSON(`admin_${adminToken}`, adminSession);

    return new Response(null, {
      status: 302,
      headers: {
        Location: "/admin/dashboard",
        "Set-Cookie": `admin_session=${adminToken}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${8 * 60 * 60}`,
      },
    });
  } catch (error) {
    console.error("Admin login error:", error);
    return new Response(
      JSON.stringify({ error: "Login failed. Please try again." }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
};

export const config: Config = {
  path: "/api/admin/login",
};
