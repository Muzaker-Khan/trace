// The built-in roles and what each may do.
//   view      read everything in the console
//   edit      run engine benchmarks
//   escalate  triage incidents, run scenarios, quarantine and block
//   admin     everything on the module, including lifting a quarantine
// The "admin" module is the administration console itself.

export type Module = "trace" | "admin";
export type Action = "view" | "edit" | "escalate" | "admin";

export interface RoleSeed {
  name: string;
  isBuiltIn: true;
  permissions: Array<{ module: Module; action: Action }>;
}

export const DEFAULT_ROLES: RoleSeed[] = [
  {
    name: "admin",
    isBuiltIn: true,
    permissions: [
      { module: "trace", action: "admin" },
      { module: "admin", action: "admin" },
    ],
  },
  // Grants are cumulative: the RBAC check is an exact "module:action" match
  // (plus the module:admin catch-all), so a role that can edit or escalate
  // must also hold view — before 2026-10-31 these two roles held only their
  // top action and could not load a single dashboard page.
  {
    name: "engineer",
    isBuiltIn: true,
    permissions: [
      { module: "trace", action: "view" },
      { module: "trace", action: "edit" },
    ],
  },
  {
    name: "l2_analyst",
    isBuiltIn: true,
    permissions: [
      { module: "trace", action: "view" },
      { module: "trace", action: "escalate" },
    ],
  },
  {
    name: "l1_analyst",
    isBuiltIn: true,
    permissions: [{ module: "trace", action: "view" }],
  },
];
