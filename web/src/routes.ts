// Client routes. The paths are unchanged from the earlier single-file app.
import type { Notify } from "./lib/data";
import type { Session } from "./lib/session";
import type { Navigate } from "./ui/context";

export type NavID = "home" | "certificates" | "applications" | "users" | "issuers" | "dns" | "audit";
export type ResourceType = "certificate" | "application" | "user" | "issuer" | "dns";

export type RouteState = {
  page: NavID;
  create?: "certificate" | "application" | "user" | "issuer" | "dns";
  detail?: ResourceType;
  id?: string;
  versionID?: string;
  versionEvents?: boolean;
  profile?: boolean;
  signup?: boolean;
  resetPassword?: boolean;
  invalid?: boolean;
  path: string;
  query: URLSearchParams;
};

export type PageProps = {
  session: Session;
  notify: Notify;
  navigate: Navigate;
  route: RouteState;
  refreshIdentity: () => Promise<boolean>;
};

export const navPaths: Record<NavID, string> = {
  home: "/",
  certificates: "/certificates",
  applications: "/applications",
  users: "/users",
  issuers: "/issuers",
  dns: "/dns-providers",
  audit: "/audit"
};

// Pages that only users with the admin global role see in the navigation.
export const adminOnlyPages: NavID[] = ["users", "issuers", "dns", "audit"];

export function parseRoute(href = window.location.href): RouteState {
  const url = new URL(href);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const query = url.searchParams;
  const parts = path.split("/").filter(Boolean);
  if (path === "/signup") return { page: "home", signup: true, path, query };
  if (path === "/reset-password") return { page: "home", resetPassword: true, path, query };
  if (path === "/profile") return { page: "home", profile: true, path, query };
  if (parts.length === 3 && ["applications", "users", "issuers", "dns-providers"].includes(parts[0]) && parts[2] === "edit") return { page: "home", invalid: true, path, query };
  if (parts.length === 5 && parts[0] === "certificates" && parts[2] === "versions" && parts[4] === "events") return { page: "certificates", id: parts[1], versionID: parts[3], versionEvents: true, path, query };
  if (parts.length === 2 && parts[0] === "certificates" && parts[1] !== "new") return { page: "certificates", detail: "certificate", id: parts[1], path, query };
  if (parts.length === 2 && parts[0] === "applications" && parts[1] !== "new") return { page: "applications", detail: "application", id: parts[1], path, query };
  if (parts.length === 2 && parts[0] === "users" && parts[1] !== "new") return { page: "users", detail: "user", id: parts[1], path, query };
  if (parts.length === 2 && parts[0] === "issuers" && parts[1] !== "new") return { page: "issuers", detail: "issuer", id: parts[1], path, query };
  if (parts.length === 2 && parts[0] === "dns-providers" && parts[1] !== "new") return { page: "dns", detail: "dns", id: parts[1], path, query };
  switch (path) {
    case "/":
      return { page: "home", path, query };
    case "/certificates":
      return { page: "certificates", path, query };
    case "/certificates/new":
      return { page: "certificates", create: "certificate", path, query };
    case "/applications":
      return { page: "applications", path, query };
    case "/applications/new":
      return { page: "applications", create: "application", path, query };
    case "/users":
      return { page: "users", path, query };
    case "/users/new":
      return { page: "users", create: "user", path, query };
    case "/issuers":
      return { page: "issuers", path, query };
    case "/issuers/new":
      return { page: "issuers", create: "issuer", path, query };
    case "/dns-providers":
      return { page: "dns", path, query };
    case "/dns-providers/new":
      return { page: "dns", create: "dns", path, query };
    case "/audit":
      return { page: "audit", path, query };
    default:
      return { page: "home", invalid: true, path, query };
  }
}
