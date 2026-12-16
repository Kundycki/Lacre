import { useCallback, useEffect, useState } from "react";

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8080";

function formatDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("es-AR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatBytes(bytes) {
  if (bytes == null) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("lacre_token") || "");
  const [role, setRole] = useState(() => localStorage.getItem("lacre_role") || "");
  const [userEmail, setUserEmail] = useState(() => localStorage.getItem("lacre_email") || "");

  // Invitación por ?invite=TOKEN
  const [inviteToken, setInviteToken] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get("invite") || "";
  });

  // Login / activación
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authNotice, setAuthNotice] = useState("");

  // Navegación y mensajes del dashboard
  const [activeTab, setActiveTab] = useState("cases");
  const [errorMsg, setErrorMsg] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  // Expedientes y documentos
  const [cases, setCases] = useState([]);
  const [selectedCase, setSelectedCase] = useState(null);
  const [documents, setDocuments] = useState([]);
  const [newCaseTitle, setNewCaseTitle] = useState("");
  const [newCaseRef, setNewCaseRef] = useState("");
  const [uploading, setUploading] = useState(false);

  // Plazos procesales
  const [deadlines, setDeadlines] = useState([]);
  const [dlCaseId, setDlCaseId] = useState("");
  const [dlTitle, setDlTitle] = useState("");
  const [dlDueAt, setDlDueAt] = useState("");
  const [dispatching, setDispatching] = useState(false);

  // Auditoría SHA-256
  const [auditResult, setAuditResult] = useState(null);
  const [auditLoading, setAuditLoading] = useState(false);

  // Equipo e invitaciones
  const [invitations, setInvitations] = useState([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("lawyer");
  const [inviting, setInviting] = useState(false);

  const clearFeedback = () => {
    setErrorMsg("");
    setSuccessMsg("");
  };

  const handleLogout = useCallback((reason = "") => {
    localStorage.removeItem("lacre_token");
    localStorage.removeItem("lacre_role");
    localStorage.removeItem("lacre_email");
    setToken("");
    setRole("");
    setUserEmail("");
    setCases([]);
    setSelectedCase(null);
    setDocuments([]);
    setDeadlines([]);
    setAuditResult(null);
    setInvitations([]);
    if (reason) setAuthError(reason);
  }, []);

  const authFetch = useCallback(
    async (path, options = {}) => {
      const headers = { ...(options.headers || {}) };
      if (token) headers.Authorization = `Bearer ${token}`;
      const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
      if (res.status === 401) {
        handleLogout("Tu sesión expiró. Ingresá nuevamente para continuar.");
        throw new Error("Sesión expirada");
      }
      return res;
    },
    [token, handleLogout]
  );

  // --- Cargas de datos ---
  const loadCases = useCallback(async () => {
    try {
      const res = await authFetch("/cases");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar los expedientes");
      const list = data.cases || [];
      setCases(list);
      setSelectedCase((prev) => {
        if (!prev && list.length > 0) return list[0];
        if (prev) return list.find((c) => c.id === prev.id) || list[0] || null;
        return null;
      });
      setDlCaseId((prev) => prev || (list[0]?.id ?? ""));
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch]);

  const loadDocuments = useCallback(
    async (caseId) => {
      if (!caseId) {
        setDocuments([]);
        return;
      }
      try {
        const res = await authFetch(`/cases/${caseId}/documents`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "No se pudieron cargar los documentos");
        setDocuments(data.documents || []);
      } catch (err) {
        if (err.message !== "Sesión expirada") setErrorMsg(err.message);
      }
    },
    [authFetch]
  );

  const loadDeadlines = useCallback(async () => {
    try {
      const res = await authFetch("/deadlines");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar los plazos");
      setDeadlines(data.deadlines || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch]);

  const loadInvitations = useCallback(async () => {
    if (role !== "admin") return;
    try {
      const res = await authFetch("/team/invitations");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar las invitaciones");
      setInvitations(data.invitations || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch, role]);

  useEffect(() => {
    if (!token) return;
    loadCases();
    loadDeadlines();
    if (role === "admin") loadInvitations();
  }, [token, role, loadCases, loadDeadlines, loadInvitations]);

  useEffect(() => {
    if (token && selectedCase?.id) {
      loadDocuments(selectedCase.id);
    } else {
      setDocuments([]);
    }
  }, [token, selectedCase, loadDocuments]);

  // --- Handlers de autenticación ---
  const handleLogin = async (e) => {
    e.preventDefault();
    setAuthError("");
    setAuthNotice("");
    setAuthLoading(true);
    try {
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email.trim(), password }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Credenciales inválidas");

      localStorage.setItem("lacre_token", data.token);
      localStorage.setItem("lacre_role", data.role || "lawyer");
      localStorage.setItem("lacre_email", email.trim());
      setToken(data.token);
      setRole(data.role || "lawyer");
      setUserEmail(email.trim());
      setPassword("");
    } catch (err) {
      setAuthError(err.message);
    } finally {
      setAuthLoading(false);
    }
  };

  const handleAcceptInvite = async (e) => {
    e.preventDefault();
    setAuthError("");
    setAuthNotice("");
    if (password.length < 10) {
      setAuthError("La contraseña debe tener al menos 10 caracteres.");
      return;
    }
    if (password !== confirmPassword) {
      setAuthError("Las contraseñas no coinciden.");
      return;
    }

    setAuthLoading(true);
    try {
      const res = await fetch(`${API_BASE}/auth/accept-invite`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: inviteToken, password }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "No se pudo activar la invitación");

      window.history.replaceState({}, document.title, window.location.pathname);
      setInviteToken("");
      setEmail(data.email || "");
      setPassword("");
      setConfirmPassword("");
      setAuthNotice(`Cuenta activada para ${data.email}. Ya podés ingresar con tu contraseña.`);
    } catch (err) {
      setAuthError(err.message);
    } finally {
      setAuthLoading(false);
    }
  };

  // --- Handlers del dashboard ---
  const handleCreateCase = async (e) => {
    e.preventDefault();
    clearFeedback();
    if (!newCaseTitle.trim()) return;
    try {
      const res = await authFetch("/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: newCaseTitle.trim(),
          reference_code: newCaseRef.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Error al crear expediente");
      setNewCaseTitle("");
      setNewCaseRef("");
      setSuccessMsg(`Expediente "${data.title}" creado y registrado en auditoría.`);
      await loadCases();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleUploadDocument = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || !selectedCase) return;
    clearFeedback();
    setUploading(true);
    try {
      const res = await authFetch(`/cases/${selectedCase.id}/documents`, {
        method: "POST",
        headers: {
          "X-Filename": file.name,
          "Content-Type": file.type || "application/octet-stream",
        },
        body: file,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Error al cifrar y subir documento");
      setSuccessMsg(`"${data.filename}" cifrado con AES-256-GCM y guardado en la bóveda.`);
      await loadDocuments(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setUploading(false);
    }
  };

  const handleDownloadDocument = async (doc) => {
    clearFeedback();
    try {
      const res = await authFetch(`/documents/${doc.id}`);
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "No se pudo descargar el documento");
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = doc.filename || "documento";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleCreateDeadline = async (e) => {
    e.preventDefault();
    clearFeedback();
    if (!dlCaseId || !dlTitle.trim() || !dlDueAt) return;
    try {
      const isoDate = new Date(dlDueAt).toISOString();
      const res = await authFetch(`/cases/${dlCaseId}/deadlines`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: dlTitle.trim(), due_at: isoDate }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Error al crear plazo");
      setDlTitle("");
      setDlDueAt("");
      setSuccessMsg(`Plazo "${data.title}" agendado.`);
      await loadDeadlines();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleCompleteDeadline = async (id) => {
    clearFeedback();
    try {
      const res = await authFetch(`/deadlines/${id}/complete`, { method: "PATCH" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "No se pudo marcar como cumplido");
      setSuccessMsg("Plazo marcado como cumplido.");
      await loadDeadlines();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleDispatchAlerts = async () => {
    clearFeedback();
    setDispatching(true);
    try {
      const res = await authFetch("/deadlines/dispatch-alerts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hours: 48 }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Error al despachar alertas");
      setSuccessMsg(
        `Despacho manual completado: ${data.alerts_sent} alerta(s) enviadas en la ventana de ${data.window_hours} horas.`
      );
      await loadDeadlines();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setDispatching(false);
    }
  };

  const handleVerifyAudit = async () => {
    clearFeedback();
    setAuditLoading(true);
    try {
      const res = await authFetch("/audit/verify");
      const data = await res.json();
      if (res.status === 200 || res.status === 409) {
        setAuditResult({ status: res.status, ...data });
      } else {
        throw new Error(data.error || "Error al verificar la cadena de auditoría");
      }
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setAuditLoading(false);
    }
  };

  const handleSendInvite = async (e) => {
    e.preventDefault();
    clearFeedback();
    if (!inviteEmail.trim()) return;
    setInviting(true);
    try {
      const res = await authFetch("/team/invitations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "No se pudo enviar la invitación");
      setInviteEmail("");
      setSuccessMsg(`Invitación enviada a ${data.email} (rol ${data.role}).`);
      await loadInvitations();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setInviting(false);
    }
  };

  // ============================================================================
  // PANTALLA DE ACCESO / ACTIVACIÓN (Glassmorphism Oliva + Dorado Apagado)
  // ============================================================================
  if (!token) {
    const isInviteMode = Boolean(inviteToken);

    return (
      <div className="relative min-h-screen overflow-hidden bg-[#111513] text-[#F7F6F2] flex items-center justify-center p-6">
        {/* Halos ambientales detrás del vidrio */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-48 -left-40 h-[62rem] w-[62rem] rounded-full lacre-glow-olive animate-lacre-olive"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-52 -right-40 h-[62rem] w-[62rem] rounded-full lacre-glow-gold animate-lacre-gold"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-20 lacre-noise"
        />

        <div className="relative z-10 w-full max-w-md rounded-2xl border border-[#C2A66B]/25 bg-[#161B18]/75 backdrop-blur-xl shadow-2xl p-8 sm:p-10">
          <div className="mb-8">
            <p className="text-xs uppercase tracking-[0.22em] text-[#C2A66B] font-medium">
              Bóveda Documental Jurídica
            </p>
            <h1 className="font-editorial text-5xl font-medium tracking-tight text-[#F7F6F2] mt-2">
              Lacre
            </h1>
            <div className="mt-4 h-px w-16 bg-gradient-to-r from-[#C2A66B]/70 to-transparent" />
            <p className="mt-4 text-[15px] text-[#C9CFC7]">
              {isInviteMode
                ? "Definí tu contraseña personal para activar el acceso institucional al estudio."
                : "Ingresá con tu correo institucional para acceder a expedientes y documentos cifrados."}
            </p>
          </div>

          {authError && (
            <div className="mb-6 rounded-xl border border-[#B8505C]/45 bg-[#7D222D]/25 px-4 py-3 text-[15px] text-[#F5C6CB]">
              {authError}
            </div>
          )}

          {authNotice && (
            <div className="mb-6 rounded-xl border border-[#7E9972]/40 bg-[#3E5236]/30 px-4 py-3 text-[15px] text-[#DCE6D8]">
              {authNotice}
            </div>
          )}

          {isInviteMode ? (
            <form onSubmit={handleAcceptInvite} className="space-y-5">
              <div>
                <label className="block text-sm font-medium text-[#DDE2DC] mb-2">
                  Nueva contraseña (mínimo 10 caracteres)
                </label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <div>
                <label className="block text-sm font-medium text-[#DDE2DC] mb-2">
                  Confirmar contraseña
                </label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <button
                type="submit"
                disabled={authLoading}
                className="w-full rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] font-medium text-base py-3.5 transition-colors cursor-pointer"
              >
                {authLoading ? "Activando cuenta..." : "Activar cuenta en Lacre"}
              </button>

              <button
                type="button"
                onClick={() => {
                  window.history.replaceState({}, document.title, window.location.pathname);
                  setInviteToken("");
                  setAuthError("");
                }}
                className="w-full text-sm text-[#C2A66B] hover:text-[#D8BF87] py-1 cursor-pointer"
              >
                Volver al inicio de sesión
              </button>
            </form>
          ) : (
            <form onSubmit={handleLogin} className="space-y-5">
              <div>
                <label className="block text-sm font-medium text-[#DDE2DC] mb-2">
                  Correo electrónico institucional
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="nombre@estudio.com"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <div>
                <label className="block text-sm font-medium text-[#DDE2DC] mb-2">
                  Contraseña
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <button
                type="submit"
                disabled={authLoading}
                className="w-full rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] font-medium text-base py-3.5 transition-colors cursor-pointer"
              >
                {authLoading ? "Verificando credenciales..." : "Ingresar a la bóveda"}
              </button>
            </form>
          )}

          <p className="mt-7 text-xs text-[#8D968E] text-center">
            Cifrado AES-256-GCM · Aislamiento por estudio · Auditoría SHA-256
          </p>
        </div>
      </div>
    );
  }

  // ============================================================================
  // PANEL PRINCIPAL (Marfil Papel + Carbón Bosque + Oliva + Bordó Lacre)
  // ============================================================================
  const navItems = [
    { id: "cases", label: "Expedientes y documentos" },
    { id: "deadlines", label: "Plazos procesales" },
    ...(role === "admin"
      ? [
          { id: "audit", label: "Auditoría SHA-256" },
          { id: "team", label: "Equipo e invitaciones" },
        ]
      : []),
  ];

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-[#F7F6F2] text-[#1C1E1C]">
      {/* Sidebar */}
      <aside className="w-full md:w-72 shrink-0 bg-[#121614] text-[#F7F6F2] flex flex-col justify-between border-b md:border-b-0 md:border-r border-white/10">
        <div className="p-6">
          <div className="pb-6 border-b border-white/10">
            <p className="text-[11px] uppercase tracking-[0.22em] text-[#C2A66B]">
              Bóveda Jurídica
            </p>
            <h1 className="font-editorial text-4xl font-medium tracking-tight text-[#F7F6F2] mt-1">
              Lacre
            </h1>
          </div>

          <div className="mt-5 mb-6 rounded-xl bg-white/[0.04] border border-white/10 p-3.5">
            <p className="text-sm font-medium text-[#F7F6F2] truncate" title={userEmail}>
              {userEmail || "Sesión activa"}
            </p>
            <span className="mt-1.5 inline-block rounded-md border border-[#C2A66B]/35 bg-[#C2A66B]/10 px-2.5 py-0.5 text-xs font-medium text-[#D8BF87]">
              {role === "admin" ? "Administrador del estudio" : "Abogado"}
            </span>
          </div>

          <nav className="space-y-1.5">
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    clearFeedback();
                    setActiveTab(item.id);
                  }}
                  className={`w-full text-left rounded-xl px-4 py-3 text-[15px] font-medium transition-colors cursor-pointer ${
                    active
                      ? "bg-[#3E5236] text-[#F7F6F2] border border-[#5B7550]/60"
                      : "text-[#C9CFC7] hover:bg-white/[0.06] hover:text-[#F7F6F2] border border-transparent"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-6 border-t border-white/10">
          <button
            onClick={() => handleLogout()}
            className="w-full rounded-xl border border-white/15 bg-transparent hover:bg-[#7D222D]/25 hover:border-[#B8505C]/40 px-4 py-2.5 text-[15px] font-medium text-[#E6EAE4] transition-colors cursor-pointer"
          >
            Cerrar sesión
          </button>
        </div>
      </aside>

      {/* Contenido principal */}
      <main className="flex-1 p-6 sm:p-10 max-w-6xl w-full mx-auto">
        {errorMsg && (
          <div className="mb-6 flex items-start justify-between gap-4 rounded-xl border border-[#E3C1C6] bg-[#F9ECEE] px-5 py-4 text-[15px] text-[#7D222D]">
            <span>{errorMsg}</span>
            <button
              onClick={() => setErrorMsg("")}
              className="text-sm font-semibold underline shrink-0 cursor-pointer"
            >
              Ocultar
            </button>
          </div>
        )}

        {successMsg && (
          <div className="mb-6 flex items-start justify-between gap-4 rounded-xl border border-[#C8D4C2] bg-[#EEF2EB] px-5 py-4 text-[15px] text-[#3E5236]">
            <span>{successMsg}</span>
            <button
              onClick={() => setSuccessMsg("")}
              className="text-sm font-semibold underline shrink-0 cursor-pointer"
            >
              Ocultar
            </button>
          </div>
        )}

        {/* ==================== TAB: EXPEDIENTES ==================== */}
        {activeTab === "cases" && (
          <div className="space-y-8">
            <div>
              <h2 className="font-editorial text-4xl font-medium text-[#1C1E1C]">
                Expedientes y documentos
              </h2>
              <p className="mt-1.5 text-[15px] text-[#565C55]">
                Todos los archivos se cifran individualmente con AES-256-GCM antes de escribirse en disco.
              </p>
            </div>

            {/* Nuevo expediente */}
            <form
              onSubmit={handleCreateCase}
              className="rounded-2xl border border-[#E4E1D8] bg-white p-6 shadow-xs"
            >
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Abrir nuevo expediente
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-2">
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Carátula o título de la causa
                  </label>
                  <input
                    type="text"
                    required
                    value={newCaseTitle}
                    onChange={(e) => setNewCaseTitle(e.target.value)}
                    placeholder="Ej. Pérez c/ Constructora del Norte s/ Daños"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Código de referencia (opcional)
                  </label>
                  <input
                    type="text"
                    value={newCaseRef}
                    onChange={(e) => setNewCaseRef(e.target.value)}
                    placeholder="Ej. EXP-2026-410"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base font-code text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
              </div>
              <div className="mt-4">
                <button
                  type="submit"
                  className="rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  Crear expediente
                </button>
              </div>
            </form>

            {/* Listado + documentos */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <section className="lg:col-span-5 rounded-2xl border border-[#E4E1D8] bg-white p-6">
                <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                  Causas del estudio ({cases.length})
                </h3>
                {cases.length === 0 ? (
                  <p className="text-[15px] text-[#666C65]">
                    Todavía no hay expedientes cargados.
                  </p>
                ) : (
                  <div className="space-y-3">
                    {cases.map((c) => {
                      const isSelected = selectedCase?.id === c.id;
                      return (
                        <button
                          key={c.id}
                          onClick={() => setSelectedCase(c)}
                          className={`w-full text-left rounded-xl border p-4 transition-colors cursor-pointer ${
                            isSelected
                              ? "border-[#3E5236] bg-[#EEF2EB]"
                              : "border-[#E4E1D8] bg-[#FCFBF9] hover:bg-[#F3F1EA]"
                          }`}
                        >
                          <p className="text-base font-semibold text-[#1C1E1C]">{c.title}</p>
                          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-sm text-[#565C55]">
                            {c.reference_code && (
                              <span className="font-code text-xs rounded-md bg-white border border-[#DCD8CC] px-2 py-0.5 text-[#3B403A]">
                                {c.reference_code}
                              </span>
                            )}
                            <span>Creado: {formatDateTime(c.created_at)}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>

              <section className="lg:col-span-7 rounded-2xl border border-[#E4E1D8] bg-white p-6">
                {!selectedCase ? (
                  <p className="text-[15px] text-[#666C65]">
                    Seleccioná un expediente de la izquierda para ver o subir documentos.
                  </p>
                ) : (
                  <>
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-5 border-b border-[#E4E1D8]">
                      <div>
                        <p className="text-xs uppercase tracking-[0.16em] text-[#666C65]">
                          Expediente seleccionado
                        </p>
                        <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mt-0.5">
                          {selectedCase.title}
                        </h3>
                      </div>

                      <label className="inline-flex items-center justify-center rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-5 py-2.5 text-[15px] font-medium transition-colors cursor-pointer shrink-0">
                        {uploading ? "Cifrando y subiendo..." : "Subir documento cifrado"}
                        <input
                          type="file"
                          className="hidden"
                          disabled={uploading}
                          onChange={handleUploadDocument}
                        />
                      </label>
                    </div>

                    <div className="mt-5 space-y-3">
                      {documents.length === 0 ? (
                        <p className="text-[15px] text-[#666C65]">
                          Este expediente aún no tiene documentos en bóveda.
                        </p>
                      ) : (
                        documents.map((doc) => (
                          <div
                            key={doc.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                          >
                            <div className="min-w-0">
                              <p className="text-base font-medium text-[#1C1E1C] truncate">
                                {doc.filename}
                              </p>
                              <p className="text-sm text-[#565C55] mt-0.5">
                                {formatBytes(doc.size_bytes)} · {formatDateTime(doc.created_at)}
                              </p>
                              <p className="font-code text-xs text-[#6B716A] mt-1 truncate">
                                SHA-256: {doc.sha256}
                              </p>
                            </div>
                            <button
                              onClick={() => handleDownloadDocument(doc)}
                              className="rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] px-4 py-2 text-sm font-medium shrink-0 transition-colors cursor-pointer"
                            >
                              Descargar archivo
                            </button>
                          </div>
                        ))
                      )}
                    </div>
                  </>
                )}
              </section>
            </div>
          </div>
        )}

        {/* ==================== TAB: PLAZOS PROCESALES ==================== */}
        {activeTab === "deadlines" && (
          <div className="space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div>
                <h2 className="font-editorial text-4xl font-medium text-[#1C1E1C]">
                  Plazos procesales
                </h2>
                <p className="mt-1.5 text-[15px] text-[#565C55]">
                  El vigilante automático envía alertas por correo cuando un vencimiento entra en las próximas 48 horas.
                </p>
              </div>

              {role === "admin" && (
                <button
                  onClick={handleDispatchAlerts}
                  disabled={dispatching}
                  className="rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] disabled:opacity-60 px-5 py-2.5 text-[15px] font-medium transition-colors cursor-pointer shrink-0"
                >
                  {dispatching ? "Despachando..." : "Despachar alertas ahora (48h)"}
                </button>
              )}
            </div>

            {/* Formulario de nuevo plazo */}
            <form
              onSubmit={handleCreateDeadline}
              className="rounded-2xl border border-[#E4E1D8] bg-white p-6"
            >
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Agendar vencimiento
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Expediente
                  </label>
                  <select
                    required
                    value={dlCaseId}
                    onChange={(e) => setDlCaseId(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  >
                    <option value="">Seleccionar expediente...</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Descripción del plazo
                  </label>
                  <input
                    type="text"
                    required
                    value={dlTitle}
                    onChange={(e) => setDlTitle(e.target.value)}
                    placeholder="Ej. Contestación de traslado"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Fecha y hora límite
                  </label>
                  <input
                    type="datetime-local"
                    required
                    value={dlDueAt}
                    onChange={(e) => setDlDueAt(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
              </div>

              <div className="mt-4">
                <button
                  type="submit"
                  className="rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  Guardar plazo
                </button>
              </div>
            </form>

            {/* Lista de plazos */}
            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-6">
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Agenda de vencimientos ({deadlines.length})
              </h3>
              {deadlines.length === 0 ? (
                <p className="text-[15px] text-[#666C65]">No hay plazos registrados.</p>
              ) : (
                <div className="space-y-3">
                  {deadlines.map((dl) => {
                    const isCompleted = dl.status === "completed";
                    const isOverdue = !isCompleted && new Date(dl.due_at).getTime() < Date.now();

                    const badgeClass = isCompleted
                      ? "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                      : isOverdue
                      ? "bg-[#F9ECEE] text-[#7D222D] border-[#E3C1C6]"
                      : "bg-[#FBF6EB] text-[#855D1B] border-[#E8D6B3]";

                    const badgeLabel = isCompleted
                      ? "Cumplido"
                      : isOverdue
                      ? "Vencido"
                      : "Pendiente";

                    return (
                      <div
                        key={dl.id}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                      >
                        <div>
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span
                              className={`inline-block rounded-lg border px-2.5 py-0.5 text-xs font-semibold ${badgeClass}`}
                            >
                              {badgeLabel}
                            </span>
                            <p className="text-base font-semibold text-[#1C1E1C]">{dl.title}</p>
                          </div>
                          <p className="text-sm text-[#565C55] mt-1">
                            Expediente: <strong className="font-medium text-[#2F332E]">{dl.case_title}</strong>
                          </p>
                          <p className="text-sm text-[#565C55] mt-0.5">
                            Vence: <span className="font-code">{formatDateTime(dl.due_at)}</span>
                            {dl.notified_at && (
                              <span className="ml-2 text-[#3E5236] font-medium">
                                · Notificado por email
                              </span>
                            )}
                          </p>
                        </div>

                        {!isCompleted && (
                          <button
                            onClick={() => handleCompleteDeadline(dl.id)}
                            className="rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] px-4 py-2 text-sm font-medium shrink-0 transition-colors cursor-pointer"
                          >
                            Marcar cumplido
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        )}

        {/* ==================== TAB: AUDITORÍA SHA-256 ==================== */}
        {activeTab === "audit" && role === "admin" && (
          <div className="space-y-8">
            <div>
              <h2 className="font-editorial text-4xl font-medium text-[#1C1E1C]">
                Auditoría criptográfica SHA-256
              </h2>
              <p className="mt-1.5 text-[15px] text-[#565C55]">
                Recalcula cada eslabón del registro del estudio para confirmar que ningún evento ni responsable fue alterado en la base de datos.
              </p>
            </div>

            <div className="rounded-2xl border border-[#E4E1D8] bg-white p-6 space-y-6">
              <button
                onClick={handleVerifyAudit}
                disabled={auditLoading}
                className="rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-3 text-base font-medium transition-colors cursor-pointer"
              >
                {auditLoading ? "Verificando cadena..." : "Verificar integridad de la cadena"}
              </button>

              {auditResult && (
                <div
                  className={`rounded-xl border p-6 ${
                    auditResult.valid
                      ? "border-[#C8D4C2] bg-[#EEF2EB] text-[#2F4028]"
                      : "border-[#E3C1C6] bg-[#F9ECEE] text-[#7D222D]"
                  }`}
                >
                  <h3 className="font-editorial text-2xl font-medium">
                    {auditResult.valid
                      ? "Cadena íntegra — sin alteraciones detectadas"
                      : "Alerta de integridad — cadena adulterada"}
                  </h3>
                  <div className="mt-3 space-y-1.5 text-[15px]">
                    <p>
                      Eventos verificados: <strong>{auditResult.checked_entries}</strong>
                    </p>
                    {auditResult.valid ? (
                      <p className="font-code text-xs break-all pt-1">
                        Hash cabeza actual: {auditResult.head_hash}
                      </p>
                    ) : (
                      <>
                        <p>
                          Ruptura detectada en registro ID:{" "}
                          <strong className="font-code">{auditResult.broken_at_id}</strong>
                        </p>
                        <p>Motivo: {auditResult.reason}</p>
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ==================== TAB: EQUIPO E INVITACIONES ==================== */}
        {activeTab === "team" && role === "admin" && (
          <div className="space-y-8">
            <div>
              <h2 className="font-editorial text-4xl font-medium text-[#1C1E1C]">
                Equipo e invitaciones
              </h2>
              <p className="mt-1.5 text-[15px] text-[#565C55]">
                Solo se admiten invitaciones hacia dominios institucionales autorizados para este estudio.
              </p>
            </div>

            <form
              onSubmit={handleSendInvite}
              className="rounded-2xl border border-[#E4E1D8] bg-white p-6"
            >
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Invitar miembro al estudio
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-2">
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Correo electrónico institucional
                  </label>
                  <input
                    type="email"
                    required
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder="abogado@estudio.com"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Rol asignado
                  </label>
                  <select
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  >
                    <option value="lawyer">Abogado</option>
                    <option value="admin">Administrador</option>
                  </select>
                </div>
              </div>
              <div className="mt-4">
                <button
                  type="submit"
                  disabled={inviting}
                  className="rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  {inviting ? "Enviando invitación..." : "Enviar invitación por correo"}
                </button>
              </div>
            </form>

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-6">
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Historial de invitaciones ({invitations.length})
              </h3>
              {invitations.length === 0 ? (
                <p className="text-[15px] text-[#666C65]">No hay invitaciones emitidas.</p>
              ) : (
                <div className="space-y-3">
                  {invitations.map((inv) => {
                    const statusClass = inv.accepted_at
                      ? "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                      : inv.expired
                      ? "bg-[#F9ECEE] text-[#7D222D] border-[#E3C1C6]"
                      : "bg-[#FBF6EB] text-[#855D1B] border-[#E8D6B3]";

                    const statusLabel = inv.accepted_at
                      ? "Activada"
                      : inv.expired
                      ? "Expirada"
                      : "Pendiente";

                    return (
                      <div
                        key={inv.id}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                      >
                        <div>
                          <p className="text-base font-medium text-[#1C1E1C]">{inv.email}</p>
                          <p className="text-sm text-[#565C55] mt-0.5">
                            Rol: {inv.role === "admin" ? "Administrador" : "Abogado"} · Expira:{" "}
                            <span className="font-code">{formatDateTime(inv.expires_at)}</span>
                          </p>
                        </div>
                        <span
                          className={`inline-block rounded-lg border px-3 py-1 text-xs font-semibold shrink-0 ${statusClass}`}
                        >
                          {statusLabel}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}