import type { Context, Config } from "@netlify/functions";
import { getStore } from "@netlify/blobs";

async function verifyAdminSession(req: Request): Promise<boolean> {
  const cookies = req.headers.get("cookie");
  if (!cookies) return false;

  const adminSessionMatch = cookies.match(/admin_session=([^;]+)/);
  if (!adminSessionMatch) return false;

  const adminToken = adminSessionMatch[1];
  const sessionsStore = getStore("sessions");
  const session = await sessionsStore.get(`admin_${adminToken}`, { type: "json" });

  if (!session || session.role !== "admin" || session.expiresAt < Date.now()) {
    return false;
  }

  return true;
}

export default async (req: Request, context: Context) => {
  if (req.method !== "GET") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers: { "Content-Type": "application/json" },
    });
  }

  const isAdmin = await verifyAdminSession(req);
  if (!isAdmin) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  try {
    const membersStore = getStore("members");
    const { blobs } = await membersStore.list();

    const members = [];
    for (const blob of blobs) {
      const member = await membersStore.get(blob.key, { type: "json" });
      if (member) {
        members.push({
          id: member.id,
          email: member.email,
          name: member.name,
          membershipType: member.membershipType,
          status: member.status,
          createdAt: member.createdAt,
        });
      }
    }

    members.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

    const stats = {
      total: members.length,
      basic: members.filter((m) => m.membershipType === "basic").length,
      full: members.filter((m) => m.membershipType === "full").length,
      active: members.filter((m) => m.status === "active").length,
    };

    return new Response(JSON.stringify({ members, stats }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  } catch (error) {
    console.error("Admin members list error:", error);
    return new Response(
      JSON.stringify({ error: "Failed to retrieve members" }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }
};

export const config: Config = {
  path: "/api/admin/members",
};
