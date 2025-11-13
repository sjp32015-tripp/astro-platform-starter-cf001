import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";
import * as crypto from "crypto";

interface Member {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  membershipType: "basic" | "full";
  createdAt: string;
  status: "active" | "inactive";
}

interface Session {
  userId: string;
  email: string;
  membershipType: "basic" | "full";
  expiresAt: number;
}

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
    const name = formData.get("name")?.toString().trim();
    const password = formData.get("password")?.toString();
    const membershipType = formData.get("membership_type")?.toString();

    if (!email || !name || !password || !membershipType) {
      return new Response(
        JSON.stringify({ error: "All fields are required" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    if (!["basic", "full"].includes(membershipType)) {
      return new Response(
        JSON.stringify({ error: "Invalid membership type" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    if (password.length < 8) {
      return new Response(
        JSON.stringify({ error: "Password must be at least 8 characters" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    const membersStore = getStore("members");
    
    const existingMember = await membersStore.get(email);
    if (existingMember) {
      return new Response(
        JSON.stringify({ error: "Email already registered" }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      );
    }

    const member: Member = {
      id: crypto.randomUUID(),
      email,
      name,
      passwordHash: hashPassword(password),
      membershipType: membershipType as "basic" | "full",
      createdAt: new Date().toISOString(),
      status: "active",
    };

    await membersStore.setJSON(email, member);

    const sessionToken = crypto.randomUUID();
    const session: Session = {
      userId: member.id,
      email: member.email,
      membershipType: member.membershipType,
      expiresAt: Date.now() + 30 * 24 * 60 * 60 * 1000,
    };

    const sessionsStore = getStore("sessions");
    await sessionsStore.setJSON(sessionToken, session);

    const redirectUrl = membershipType === "basic" ? "/community-hub" : "/members";

    return new Response(null, {
      status: 302,
      headers: {
        Location: redirectUrl,
        "Set-Cookie": `session=${sessionToken}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${30 * 24 * 60 * 60}`,
      },
    });
  } catch (error) {
    console.error("Registration error:", error);
    return new Response(
      JSON.stringify({ error: "Registration failed. Please try again." }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
};

export const config: Config = {
  path: "/api/register",
};
