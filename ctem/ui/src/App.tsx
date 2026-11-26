import React, { useEffect, useState } from "react";
import {
  FileCheck2,
  LayoutDashboard,
  ListOrdered,
  LogOut,
  Moon,
  Server,
  Shield,
  Sun,
  TicketCheck,
} from "lucide-react";
import {
  ctemApi,
  getStoredToken,
  setStoredToken,
  UserRead,
} from "./api/client";
import { Dashboard } from "./pages/Dashboard";
import { Assets } from "./pages/Assets";
import { RiskQueue } from "./pages/RiskQueue";
import { Validation } from "./pages/Validation";
import { TicketsAudit } from "./pages/TicketsAudit";

type TabKey = "dashboard" | "assets" | "risk" | "validation" | "tickets";

export const App: React.FC = () => {
  const [darkMode, setDarkMode] = useState(true);
  const [currentUser, setCurrentUser] = useState<UserRead | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [activeTab, setActiveTab] = useState<TabKey>("dashboard");
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    null
  );

  // Login form state
  const [email, setEmail] = useState("admin@ctem.local");
  const [password, setPassword] = useState("ChangeMeAdmin123!");
  const [loginError, setLoginError] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [darkMode]);

  useEffect(() => {
    const checkSession = async () => {
      const token = getStoredToken();
      if (!token) {
        setAuthChecking(false);
        return;
      }
      try {
        const me = await ctemApi.getMe();
        setCurrentUser(me);
      } catch {
        setStoredToken(null);
      } finally {
        setAuthChecking(false);
      }
    };
    void checkSession();
  }, []);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    try {
      const resp = await ctemApi.login(email, password);
      setStoredToken(resp.access_token);
      setCurrentUser(resp.user);
    } catch (err) {
      setLoginError(
        err instanceof Error ? err.message : "Authentication failed"
      );
    }
  };

  const handleLogout = () => {
    setStoredToken(null);
    setCurrentUser(null);
  };

  const handleOpenFindingInValidation = (findingId: string) => {
    setSelectedFindingId(findingId);
    setActiveTab("validation");
  };

  if (authChecking) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400 text-sm">
        Initializing CTEM Platform v2...
      </div>
    );
  }

  if (!currentUser) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-100 dark:bg-slate-950 p-4">
        <div className="w-full max-w-md p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-xl space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
              <Shield className="w-7 h-7" />
            </div>
            <div>
              <h1 className="text-lg font-bold text-slate-900 dark:text-white">
                CTEM Platform (v2)
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Continuous Threat Exposure Management Console
              </p>
            </div>
          </div>

          {loginError && (
            <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/30 text-red-400 text-xs">
              {loginError}
            </div>
          )}

          <form onSubmit={handleLogin} className="space-y-4 text-xs">
            <div>
              <label className="block font-medium text-slate-600 dark:text-slate-300 mb-1">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
              />
            </div>

            <div>
              <label className="block font-medium text-slate-600 dark:text-slate-300 mb-1">
                Password
              </label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
              />
            </div>

            <button
              type="submit"
              className="w-full py-2.5 rounded-lg font-semibold bg-cyan-600 hover:bg-cyan-500 text-white shadow-sm transition"
            >
              Sign In to CTEM Console
            </button>
          </form>

          <div className="pt-2 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-400 flex items-center justify-between">
            <span>Scope → Discover → Prioritize → Validate → Mobilize</span>
            <button
              onClick={() => setDarkMode(!darkMode)}
              className="p-1.5 rounded-lg bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
            >
              {darkMode ? (
                <Sun className="w-3.5 h-3.5" />
              ) : (
                <Moon className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const navItems: Array<{
    key: TabKey;
    label: string;
    stage: string;
    icon: React.ReactNode;
  }> = [
    {
      key: "dashboard",
      label: "Executive Dashboard",
      stage: "Overview",
      icon: <LayoutDashboard className="w-4 h-4" />,
    },
    {
      key: "assets",
      label: "Assets & Scope Guard",
      stage: "1–2. Scope & Discover",
      icon: <Server className="w-4 h-4" />,
    },
    {
      key: "risk",
      label: "Prioritized Risk Queue",
      stage: "3. Prioritize",
      icon: <ListOrdered className="w-4 h-4" />,
    },
    {
      key: "validation",
      label: "Validation Workbench",
      stage: "4. Validate",
      icon: <FileCheck2 className="w-4 h-4" />,
    },
    {
      key: "tickets",
      label: "Tickets & Audit Trail",
      stage: "5. Mobilize",
      icon: <TicketCheck className="w-4 h-4" />,
    },
  ];

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Sidebar Navigation */}
      <aside className="w-full md:w-64 shrink-0 bg-white dark:bg-slate-900 border-b md:border-b-0 md:border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between">
        <div>
          {/* Brand Header */}
          <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white">
                  CTEM Platform
                </div>
                <div className="text-[10px] font-mono text-cyan-500">
                  v2.0 · Zero-Static-Config
                </div>
              </div>
            </div>

            <button
              onClick={() => setDarkMode(!darkMode)}
              className="p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:text-cyan-400"
              title="Toggle Dark / Light Theme"
            >
              {darkMode ? (
                <Sun className="w-4 h-4" />
              ) : (
                <Moon className="w-4 h-4" />
              )}
            </button>
          </div>

          {/* Navigation Links */}
          <nav className="p-3 space-y-1.5">
            {navItems.map((item) => {
              const active = activeTab === item.key;
              return (
                <button
                  key={item.key}
                  onClick={() => setActiveTab(item.key)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-left transition ${
                    active
                      ? "bg-cyan-500/15 text-cyan-500 dark:text-cyan-300 border border-cyan-500/30 font-semibold"
                      : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60"
                  }`}
                >
                  {item.icon}
                  <div>
                    <div className="text-xs leading-tight">{item.label}</div>
                    <div className="text-[10px] opacity-75 font-mono">
                      {item.stage}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Logged-in User Footer */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
          <div className="truncate">
            <div className="font-semibold text-slate-900 dark:text-white truncate">
              {currentUser.email}
            </div>
            <div className="text-[10px] font-mono uppercase text-cyan-400">
              Role: {currentUser.role}
            </div>
          </div>
          <button
            onClick={handleLogout}
            className="p-1.5 rounded-lg text-slate-400 hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800"
            title="Sign Out"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 p-6 overflow-y-auto">
        {activeTab === "dashboard" && (
          <Dashboard
            onSelectFindingForValidation={handleOpenFindingInValidation}
            onNavigateTab={(tab) => setActiveTab(tab)}
          />
        )}
        {activeTab === "assets" && <Assets />}
        {activeTab === "risk" && (
          <RiskQueue
            onSelectFindingForValidation={handleOpenFindingInValidation}
          />
        )}
        {activeTab === "validation" && (
          <Validation
            selectedFindingId={selectedFindingId}
            onSelectFinding={(id) => setSelectedFindingId(id)}
          />
        )}
        {activeTab === "tickets" && <TicketsAudit />}
      </main>
    </div>
  );
};
