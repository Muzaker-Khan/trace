import "dotenv/config";
import { randomBytes } from "node:crypto";
import bcrypt from "bcryptjs";
import { DEFAULT_ROLES } from "../src/services/permissions.ts";
import { prisma } from "../src/lib/prisma.ts";

// Creates the built-in roles and, on a new installation, the first
// administrator. Safe to run again: it never changes an existing account.
async function main() {
  for (const roleSeed of DEFAULT_ROLES) {
    const role = await prisma.role.upsert({
      where: { name: roleSeed.name },
      update: {},
      create: { name: roleSeed.name, isBuiltIn: true },
    });
    await prisma.permission.deleteMany({ where: { roleId: role.id } });
    await prisma.permission.createMany({
      data: roleSeed.permissions.map((p) => ({ roleId: role.id, module: p.module, action: p.action })),
    });
  }

  const adminRole = await prisma.role.findUniqueOrThrow({ where: { name: "admin" } });
  const email = (process.env.TRACE_ADMIN_EMAIL ?? "admin@trace.local").toLowerCase();
  if (await prisma.user.findUnique({ where: { email } })) {
    console.log(`Roles are up to date. The account ${email} already exists and was left as it is.`);
    return;
  }

  // No built-in default password: a product that ships one is found by
  // anyone who reads its documentation. Either the installer supplies one, or
  // a random one is printed here once. Either way it must be replaced at
  // first sign-in.
  const supplied = process.env.TRACE_ADMIN_PASSWORD ?? process.env.DEMO_ADMIN_PASSWORD;
  const password = supplied ?? randomBytes(18).toString("base64url");
  if (password.length < 12) throw new Error("TRACE_ADMIN_PASSWORD must be at least 12 characters");

  await prisma.user.create({
    data: { email, name: "Administrator", passwordHash: await bcrypt.hash(password, 12), roleId: adminRole.id, mustChangePassword: true },
  });
  console.log(`Created the first administrator: ${email}`);
  console.log(supplied ? "Password: the one supplied in TRACE_ADMIN_PASSWORD." : `Password (shown once): ${password}`);
  console.log("It must be changed at first sign-in.");
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
