import { useEffect, useState } from "react";
import { api, setCsrf, type User } from "./api";
import { AdminPage } from "./pages/AdminPage";
import { LoginPage } from "./pages/LoginPage";
import { PolicyWorkspace } from "./pages/PolicyWorkspace";

type View = "policies" | "admin";

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(true);
  const [view, setView] = useState<View>("policies");

  // Restore an existing session on reload.
  useEffect(() => {
    api<{ user: User; csrfToken: string }>("GET", "/auth/me")
      .then((r) => {
        setCsrf(r.csrfToken);
        setUser(r.user);
      })
      .catch(() => setUser(null))
      .finally(() => setChecking(false));
  }, []);

  if (checking) return <main className="center">Loading…</main>;
  if (!user)
    return (
      <LoginPage
        onLogin={(u, csrf) => {
          setCsrf(csrf);
          setUser(u);
        }}
      />
    );

  const logout = async () => {
    await api("POST", "/auth/logout").catch(() => {});
    setUser(null);
  };

  return (
    <div className="shell">
      <header className="topbar">
        <strong>🔥 Firewall Forge</strong>
        <nav>
          <button className={view === "policies" ? "tab active" : "tab"} onClick={() => setView("policies")}>
            Policies
          </button>
          {user.role === "admin" && (
            <button className={view === "admin" ? "tab active" : "tab"} onClick={() => setView("admin")}>
              Admin & audit
            </button>
          )}
        </nav>
        <span className="muted">
          {user.username} · {user.role}
        </span>
        <button onClick={logout}>Sign out</button>
      </header>
      <main>{view === "policies" ? <PolicyWorkspace user={user} /> : <AdminPage />}</main>
    </div>
  );
}
