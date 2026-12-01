// The app shell: session handling, routing, navigation, search, theme, and
// notifications. The session logic is unchanged from the earlier
// single-file app.
import { QueryClientProvider } from "@tanstack/react-query";
import {
  Activity, AppWindow, BadgeCheck, Globe2, KeyRound, LayoutDashboard, LogOut, Menu as MenuIcon, Monitor, Moon, Search, ShieldCheck, Sun, UserCog, Users
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { rowsOf, type NoticeTone } from "./lib/data";
import { appTitle, certificateTitle, identityText, initials, label } from "./lib/format";
import { useAsync, useDebounced } from "./lib/hooks";
import {
  api, authExpiredEvent, clearSession, copyLatestSession, isAdmin, loadSession, newLoginSession, queryClient, refreshSession, saveSession,
  sessionAdoptedEvent, sessionSync, type Identity, type Session, type TokenResponse
} from "./lib/session";
import { accessRefreshDelayMs, isAccessCappedBySession, isAccessExpired, isSessionExpired, parseExpiresAt } from "./session-clock";
import { adminOnlyPages, navPaths, parseRoute, type NavID, type PageProps, type RouteState } from "./routes";
import { AppContext } from "./ui/context";
import { Avatar } from "./ui/core";
import { ToastStack, useOutside, type ToastNotice } from "./ui/overlay";
import { ApplicationCreatePage, ApplicationDetailPage, ApplicationsPage } from "./pages/applications";
import { AuditPage } from "./pages/audit";
import { LoginPage, ResetPasswordPage, SignupPage, type LoginNotice } from "./pages/auth";
import { CertificateCreatePage, CertificateDetailPage, CertificateVersionEventsPage, CertificatesPage } from "./pages/certificates";
import { NotFoundPage } from "./pages/common";
import { DNSCreatePage, DNSDetailPage, DNSPage } from "./pages/dns";
import { HomePage } from "./pages/home";
import { IssuerCreatePage, IssuerDetailPage, IssuersPage } from "./pages/issuers";
import { ProfilePage } from "./pages/profile";
import { UserCreatePage, UserDetailPage, UsersPage } from "./pages/users";

const toastLimit = 4;
const toastVisibleMs = 6_000;
const toastErrorVisibleMs = 12_000;
const toastFadeMs = 3_000;
let nextNoticeID = 0;
const noticeTimers = new Map<number, number[]>();

type NavItem = { id: NavID; label: string; icon: any };
const navSections: { title?: string; items: NavItem[] }[] = [
  { items: [{ id: "home", label: "Overview", icon: LayoutDashboard }] },
  { title: "Inventory", items: [{ id: "certificates", label: "Certificates", icon: BadgeCheck }, { id: "applications", label: "Applications", icon: AppWindow }] },
  { title: "Configuration", items: [{ id: "issuers", label: "Issuers", icon: KeyRound }, { id: "dns", label: "DNS providers", icon: Globe2 }] },
  { title: "Administration", items: [{ id: "users", label: "Users", icon: Users }, { id: "audit", label: "Audit log", icon: Activity }] }
];

// An error text from errorText() ends with the request ID. Notices without a
// tone use this to choose the error style.
function inferTone(message: string): NoticeTone {
  return /request_id=|^[a-z0-9_]+: /.test(message) ? "error" : "ok";
}

type Theme = "system" | "light" | "dark";
const themeKey = "certhub.theme";

function useTheme(): [Theme, (theme: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const stored = window.localStorage.getItem(themeKey);
      return stored === "light" || stored === "dark" ? stored : "system";
    } catch {
      return "system";
    }
  });
  useEffect(() => {
    if (theme === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
    try {
      if (theme === "system") window.localStorage.removeItem(themeKey);
      else window.localStorage.setItem(themeKey, theme);
    } catch {
      // The theme is a convenience. Without storage it resets on reload.
    }
  }, [theme]);
  return [theme, setTheme];
}

function AppShell() {
  const [session, setSession] = useState<Session | undefined>(() => {
    const stored = loadSession();
    sessionSync.track(stored);
    return stored;
  });
  const [route, setRoute] = useState<RouteState>(() => parseRoute());
  const [loginNotice, setLoginNotice] = useState<LoginNotice | undefined>(undefined);
  const [notices, setNotices] = useState<ToastNotice[]>([]);
  const [theme, setTheme] = useTheme();
  const [navOpen, setNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const admin = isAdmin(session);
  const visibleNav = (id: NavID) => admin || !adminOnlyPages.includes(id);
  const clearNoticeTimers = (id: number) => {
    noticeTimers.get(id)?.forEach((timer) => window.clearTimeout(timer));
    noticeTimers.delete(id);
  };
  const dismissNotice = (id: number) => {
    clearNoticeTimers(id);
    setNotices((current) => current.filter((notice) => notice.id !== id));
  };
  const fadeNotice = (id: number) => {
    setNotices((current) => current.map((notice) => notice.id === id ? { ...notice, closing: true } : notice));
    const removeTimer = window.setTimeout(() => dismissNotice(id), toastFadeMs);
    noticeTimers.set(id, [...(noticeTimers.get(id) || []), removeTimer]);
  };
  const notify = (message: string, tone?: NoticeTone) => {
    if (!message) return;
    const id = nextNoticeID + 1;
    nextNoticeID = id;
    const resolved = tone || inferTone(message);
    setNotices((current) => [...current, { id, message, tone: resolved, closing: false }].slice(-toastLimit));
    const fadeTimer = window.setTimeout(() => fadeNotice(id), resolved === "error" ? toastErrorVisibleMs : toastVisibleMs);
    noticeTimers.set(id, [fadeTimer]);
  };
  const navigate = (to: string, replace = false) => {
    if (to !== `${window.location.pathname}${window.location.search}`) {
      window.history[replace ? "replaceState" : "pushState"]({}, "", to);
    }
    setRoute(parseRoute());
  };
  const refreshIdentity = async () => {
    if (!session?.accessToken) return false;
    const result = await api<{ identity: Identity }>("/v1/auth/me", session);
    if (result.data?.identity) {
      const next = { ...session, identity: result.data.identity };
      saveSession(next);
      setSession(next);
      return true;
    }
    if (result.status === 401 || result.status === 403) {
      saveSession(undefined);
      setSession(undefined);
    }
    return false;
  };
  const logout = async () => {
    if (session) await api("/v1/auth/logout", session, { method: "POST" });
    clearSession();
    setSession(undefined);
    navigate("/", true);
  };

  useEffect(() => {
    const listener = () => setSession(undefined);
    window.addEventListener(authExpiredEvent, listener);
    return () => window.removeEventListener(authExpiredEvent, listener);
  }, []);

  useEffect(() => {
    // Another tab of this login session refreshed the access token. Update the
    // session object in place, as refreshSession does, so requests that hold it
    // send the new token, and render with it to schedule the next refresh.
    const listener = () => setSession((current) => {
      if (!current) return current;
      copyLatestSession(current);
      return { ...current };
    });
    window.addEventListener(sessionAdoptedEvent, listener);
    return () => window.removeEventListener(sessionAdoptedEvent, listener);
  }, []);

  useEffect(() => {
    return () => {
      noticeTimers.forEach((timers) => timers.forEach((timer) => window.clearTimeout(timer)));
      noticeTimers.clear();
    };
  }, []);

  useEffect(() => {
    const listener = () => setRoute(parseRoute());
    window.addEventListener("popstate", listener);
    return () => window.removeEventListener("popstate", listener);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    setNavOpen(false);
    setPaletteOpen(false);
  }, [route.path, route.query.toString()]);

  useEffect(() => {
    if (!session?.accessToken) return;
    if (isAccessExpired(session) || isSessionExpired(session)) {
      clearSession(true);
      setSession(undefined);
      return;
    }
    const sessionExpiresAt = parseExpiresAt(session.sessionExpiresAt);
    const cappedBySession = isAccessCappedBySession(session);
    const refreshDelay = accessRefreshDelayMs(session);
    const delay = cappedBySession && sessionExpiresAt !== undefined ? sessionExpiresAt - Date.now() : refreshDelay;
    if (delay === undefined) return;
    let canceled = false;
    const timeout = window.setTimeout(() => {
      if (cappedBySession) {
        clearSession(true);
        setSession(undefined);
        return;
      }
      refreshSession(session).then((refreshed) => {
        if (canceled) return;
        if (!refreshed) return;
        const latest = loadSession();
        if (latest?.accessToken) setSession(latest);
      });
    }, Math.max(0, delay));
    return () => {
      canceled = true;
      window.clearTimeout(timeout);
    };
  }, [session?.accessExpiresAt, session?.accessToken, session?.sessionExpiresAt]);

  useEffect(() => {
    if (!session?.accessToken || session.identity) return;
    void refreshIdentity();
  }, [session?.accessToken, session?.identity]);

  useEffect(() => {
    const url = new URL(window.location.href);
    const handoff = url.searchParams.get("handoff_id") || url.searchParams.get("handoff");
    if (!handoff) return;
    url.search = "";
    window.history.replaceState({}, "", url);
    api<TokenResponse>("/v1/auth/oidc/handoff", undefined, {
      method: "POST",
      body: JSON.stringify({ handoff_id: handoff })
    }).then((result) => {
      if (result.data) {
        const next = newLoginSession(result.data, result);
        saveSession(next);
        setSession(next);
      } else {
        setLoginNotice({ message: `SSO sign-in failed: ${result.error?.message || result.error?.code || `HTTP ${result.status}`}`, tone: "error" });
      }
    });
  }, []);

  useEffect(() => {
    if (!session?.identity) return;
    if (!visibleNav(route.page)) navigate("/", true);
  }, [session?.identity, route.page]);

  // The count of certificates that need attention, for the navigation badge.
  const summary = useAsync<any>(session?.accessToken ? session : undefined, session?.accessToken ? "/v1/certificates/summary" : "", [route.path]);
  const attentionCount = Number(summary.data?.needs_attention || 0);

  const actions = { notify, navigate };
  if (!session?.accessToken) {
    if (route.signup) return <AppContext.Provider value={actions}><SignupPage route={route} navigate={navigate} onDone={(message) => setLoginNotice({ message, tone: "ok" })} /></AppContext.Provider>;
    if (route.resetPassword) return <AppContext.Provider value={actions}><ResetPasswordPage route={route} navigate={navigate} onDone={(message) => setLoginNotice({ message, tone: "ok" })} /></AppContext.Provider>;
    return <AppContext.Provider value={actions}><LoginPage onLogin={setSession} notice={loginNotice} /></AppContext.Provider>;
  }

  const Page = route.invalid ? NotFoundPage :
    route.profile ? ProfilePage :
    route.versionEvents ? CertificateVersionEventsPage :
    route.detail === "certificate" ? CertificateDetailPage :
    route.detail === "application" ? ApplicationDetailPage :
    route.detail === "user" ? UserDetailPage :
    route.detail === "issuer" ? IssuerDetailPage :
    route.detail === "dns" ? DNSDetailPage :
    route.create === "certificate" ? CertificateCreatePage :
    route.create === "application" ? ApplicationCreatePage :
    route.create === "user" ? UserCreatePage :
    route.create === "issuer" ? IssuerCreatePage :
    route.create === "dns" ? DNSCreatePage : {
      home: HomePage,
      certificates: CertificatesPage,
      applications: ApplicationsPage,
      users: UsersPage,
      issuers: IssuersPage,
      dns: DNSPage,
      audit: AuditPage
    }[route.page];
  const pageProps: PageProps = { session, notify, navigate, route, refreshIdentity };
  const activeNav = route.profile ? undefined : route.page;
  const ThemeIcon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor;
  return (
    <AppContext.Provider value={actions}>
      <div className={`shell${navOpen ? " nav-open" : ""}`}>
        <aside className="sidebar" aria-label="Main navigation">
          <div className="brand">
            <span className="brand-mark"><ShieldCheck size={18} aria-hidden="true" /></span>
            <span className="brand-name">Certhub</span>
          </div>
          <nav>
            {navSections.map((section, i) => {
              const items = section.items.filter((item) => visibleNav(item.id));
              if (!items.length) return null;
              return (
                <div key={section.title || i}>
                  {section.title ? <div className="nav-section">{section.title}</div> : null}
                  {items.map((item) => (
                    <a
                      key={item.id}
                      href={navPaths[item.id]}
                      className={`nav-item${activeNav === item.id ? " active" : ""}`}
                      aria-current={activeNav === item.id ? "page" : undefined}
                      onClick={(e: MouseEvent) => {
                        if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
                        e.preventDefault();
                        navigate(navPaths[item.id]);
                      }}
                    >
                      <item.icon size={16} aria-hidden="true" />
                      {item.label}
                      {item.id === "certificates" && attentionCount > 0 ? <span className="count" title={`${attentionCount} certificates need attention`}>{attentionCount}</span> : null}
                    </a>
                  ))}
                </div>
              );
            })}
          </nav>
          <div className="sidebar-foot">
            <UserMenu identity={session.identity} theme={theme} setTheme={setTheme} onProfile={() => navigate("/profile")} onLogout={() => void logout()} />
          </div>
        </aside>
        {navOpen ? <div className="nav-backdrop" onClick={() => setNavOpen(false)} /> : null}
        <div className="main">
          <header className="topbar">
            <button type="button" className="btn icon ghost menu-button" aria-label="Open navigation" onClick={() => setNavOpen(true)}><MenuIcon size={18} aria-hidden="true" /></button>
            <div className="topbar-right">
              <button type="button" className="search-trigger" aria-label="Search" onClick={() => setPaletteOpen(true)}>
                <Search size={15} aria-hidden="true" /><span className="label">Search</span><kbd>Ctrl K</kbd>
              </button>
              <button
                type="button"
                className="btn icon ghost"
                title={`Theme: ${label(theme)}`}
                aria-label={`Theme: ${label(theme)}. Change theme`}
                onClick={() => setTheme(theme === "system" ? "dark" : theme === "dark" ? "light" : "system")}
              >
                <ThemeIcon size={16} aria-hidden="true" />
              </button>
            </div>
          </header>
          <main className="content" id="main">
            <Page {...pageProps} />
          </main>
        </div>
      </div>
      {paletteOpen ? <CommandPalette session={session} admin={admin} onClose={() => setPaletteOpen(false)} navigate={navigate} /> : null}
      {notices.length ? <ToastStack notices={notices} onDismiss={dismissNotice} /> : null}
    </AppContext.Provider>
  );
}

function UserMenu(props: { identity?: Identity; theme: Theme; setTheme: (theme: Theme) => void; onProfile: () => void; onLogout: () => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement | null>(null);
  useOutside(ref, () => setOpen(false), open);
  const identity = props.identity as any;
  const name = identityText(identity);
  return (
    <div className="menu-wrap" ref={ref} style={{ width: "100%" }}>
      <button type="button" className="user-chip" aria-haspopup="menu" aria-expanded={open} title="Profile, theme, and sign out" onClick={() => setOpen(!open)}>
        <Avatar text={initials(identity?.display_name || name)} />
        <span className="who">
          <strong>{name}</strong>
          <span>{identity?.global_role ? label(identity.global_role) : "Signed in"}</span>
        </span>
      </button>
      {open ? (
        <div className="menu up" role="menu" style={{ width: "100%" }}>
          <button type="button" role="menuitem" className="menu-item" onClick={() => { setOpen(false); props.onProfile(); }}>
            <UserCog size={15} aria-hidden="true" /><span>Profile and security<small>Account details, two-factor sign-in</small></span>
          </button>
          <div className="menu-sep" />
          <div className="menu-label">Theme</div>
          {([["system", "System", Monitor], ["light", "Light", Sun], ["dark", "Dark", Moon]] as [Theme, string, any][]).map(([id, text, Icon]) => (
            <button key={id} type="button" role="menuitemradio" aria-checked={props.theme === id} className={`menu-item${props.theme === id ? " selected" : ""}`} onClick={() => props.setTheme(id)}>
              <Icon size={15} aria-hidden="true" /><span>{text}</span>
            </button>
          ))}
          <div className="menu-sep" />
          <button type="button" role="menuitem" className="menu-item" onClick={() => { setOpen(false); props.onLogout(); }}>
            <LogOut size={15} aria-hidden="true" /><span>Sign out</span>
          </button>
        </div>
      ) : null}
    </div>
  );
}

type PaletteItem = { group: string; label: string; detail?: string; to: string; mono?: boolean };

const paletteLinks: { label: string; to: string; page: NavID }[] = [
  { label: "Overview", to: "/", page: "home" },
  { label: "Certificates", to: "/certificates", page: "certificates" },
  { label: "Certificates that need attention", to: "/certificates?view=attention", page: "certificates" },
  { label: "Create certificate", to: "/certificates/new", page: "certificates" },
  { label: "Applications", to: "/applications", page: "applications" },
  { label: "Issuers", to: "/issuers", page: "issuers" },
  { label: "DNS providers", to: "/dns-providers", page: "dns" },
  { label: "Users", to: "/users", page: "users" },
  { label: "Audit log", to: "/audit", page: "audit" }
];

function CommandPalette(props: { session: Session; admin: boolean; onClose: () => void; navigate: (to: string) => void }) {
  const [text, setText] = useState("");
  const [selected, setSelected] = useState(0);
  const ref = useRef<HTMLDivElement | null>(null);
  useOutside(ref, props.onClose, true);
  const query = useDebounced(text.trim().toLowerCase(), 200);
  const certs = useAsync<{ certificates: any[] }>(props.session, query ? `/v1/certificates?search=${encodeURIComponent(query)}&limit=6` : "", [query]);
  const apps = useAsync<{ applications: any[] }>(props.session, query ? `/v1/applications?search=${encodeURIComponent(query)}&limit=5` : "", [query]);
  const items: PaletteItem[] = [
    ...rowsOf(certs).map((cert) => ({ group: "Certificates", label: certificateTitle(cert), detail: label(cert.status), to: `/certificates/${cert.id}`, mono: true })),
    ...rowsOf(apps).map((app) => ({ group: "Applications", label: appTitle(app), detail: app.name, to: `/applications/${app.id}` })),
    ...paletteLinks
      .filter((link) => props.admin || !adminOnlyPages.includes(link.page))
      .filter((link) => !query || link.label.toLowerCase().includes(query))
      .map((link) => ({ group: "Go to", label: link.label, to: link.to }))
  ];
  useEffect(() => setSelected(0), [query, items.length]);
  const open = (item?: PaletteItem) => {
    if (!item) return;
    props.onClose();
    props.navigate(item.to);
  };
  let lastGroup = "";
  return (
    <div className="overlay top" role="presentation">
      <div className="palette" ref={ref} role="dialog" aria-modal="true" aria-label="Search">
        <div className="palette-input">
          <Search size={18} aria-hidden="true" />
          <input
            autoFocus
            aria-label="Search certificates, applications, and pages"
            placeholder="Search certificates, applications, and pages"
            value={text}
            onChange={(e: any) => setText(e.target.value)}
            onKeyDown={(e: any) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setSelected((s) => Math.min(items.length - 1, s + 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setSelected((s) => Math.max(0, s - 1)); }
              if (e.key === "Enter") { e.preventDefault(); open(items[selected]); }
            }}
          />
          <span className="kbd">Esc</span>
        </div>
        <div className="palette-list" role="listbox" aria-label="Results">
          {items.map((item, i) => {
            const head = item.group !== lastGroup ? <div className="palette-group">{item.group}</div> : null;
            lastGroup = item.group;
            return (
              <div key={`${item.to}-${i}`}>
                {head}
                <button type="button" role="option" aria-selected={i === selected} className={`palette-item${i === selected ? " sel" : ""}`} onMouseEnter={() => setSelected(i)} onClick={() => open(item)}>
                  <span className={item.mono ? "mono" : ""}>{item.label}</span>
                  {item.detail ? <span className="s">{item.detail}</span> : null}
                </button>
              </div>
            );
          })}
          {!items.length ? <div className="palette-empty">{certs.loading || apps.loading ? "Searching" : "No results"}</div> : null}
        </div>
      </div>
    </div>
  );
}

export function App() {
  return <QueryClientProvider client={queryClient}><AppShell /></QueryClientProvider>;
}
