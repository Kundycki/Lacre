import { useEffect, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  FolderLock,
  CalendarClock,
  FileText,
  Upload,
  Download,
  Plus,
  LogOut,
  Lock,
  X,
  CheckCircle2,
  Clock,
  Send,
  RefreshCw,
  Users,
  Mail,
} from 'lucide-react';
import { api } from './api';

export default function App() {
  const [session, setSession] = useState(() => {
    const saved = localStorage.getItem('boveda_session');
    return saved ? JSON.parse(saved) : null;
  });

  // Navegación: 'cases' | 'deadlines' | 'audit' | 'team'
  const [activeTab, setActiveTab] = useState('cases');

  // Auth (Login / Activación por invitación)
  const [inviteToken, setInviteToken] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('invite') || '';
  });
  const [email, setEmail] = useState('abogado@norte.com');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');
  const [authSuccess, setAuthSuccess] = useState('');
  const [authLoading, setAuthLoading] = useState(false);

  // Expedientes y documentos
  const [cases, setCases] = useState([]);
  const [selectedCase, setSelectedCase] = useState(null);
  const [documents, setDocuments] = useState([]);
  const [loadingDocs, setLoadingDocs] = useState(false);
  const [statusMsg, setStatusMsg] = useState(null);

  // Modal nuevo expediente
  const [showNewCase, setShowNewCase] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newRef, setNewRef] = useState('');

  // Plazos procesales
  const [deadlines, setDeadlines] = useState([]);
  const [showNewDeadline, setShowNewDeadline] = useState(false);
  const [dlCaseId, setDlCaseId] = useState('');
  const [dlTitle, setDlTitle] = useState('');
  const [dlDueAt, setDlDueAt] = useState('');
  const [dispatching, setDispatching] = useState(false);

  // Auditoría SHA-256
  const [auditResult, setAuditResult] = useState(null);
  const [auditLoading, setAuditLoading] = useState(false);

  // Equipo / Invitaciones (solo admin)
  const [invitations, setInvitations] = useState([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('lawyer');
  const [inviting, setInviting] = useState(false);

  const handleLogout = (reason = '') => {
    localStorage.removeItem('boveda_session');
    setSession(null);
    setCases([]);
    setSelectedCase(null);
    setDocuments([]);
    setDeadlines([]);
    setAuditResult(null);
    setInvitations([]);
    setActiveTab('cases');
    setStatusMsg('');
    if (reason) setAuthError(reason);
  };

  const handleAuthError = (err) => {
  if (err.status === 401 || err.message?.includes('Token')) {
    handleLogout('Tu sesión expiró. Volvé a iniciar sesión.');
  } else {
    setStatusMsg({ type: 'error', text: err.message });
  }
};

  const handleAuthSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');
    setAuthSuccess('');
    setAuthLoading(true);
    try {
      if (inviteToken) {
        const res = await api.acceptInvite({ token: inviteToken, password });
        window.history.replaceState({}, '', '/');
        setInviteToken('');
        setEmail(res.email || '');
        setPassword('');
        setAuthSuccess('Cuenta institucional activada. Ya podés iniciar sesión.');
      } else {
        const data = await api.login(email, password);
        const nextSession = { token: data.token, role: data.role, email };
        localStorage.setItem('boveda_session', JSON.stringify(nextSession));
        setSession(nextSession);
        setPassword('');
      }
    } catch (err) {
      setAuthError(err.message);
    } finally {
      setAuthLoading(false);
    }
  };

  const loadCases = async () => {
    if (!session) return;
    try {
      const data = await api.getCases(session.token);
      const list = data.cases || [];
      setCases(list);
      if (list.length > 0 && !dlCaseId) {
        setDlCaseId(list[0].id);
      }
    } catch (err) {
      handleAuthError(err);
    }
  };

  const loadDocuments = async (caseItem) => {
    setSelectedCase(caseItem);
    setLoadingDocs(true);
    try {
      const data = await api.getDocuments(session.token, caseItem.id);
      setDocuments(data.documents || []);
    } catch (err) {
      handleAuthError(err);
    } finally {
      setLoadingDocs(false);
    }
  };

  const loadDeadlines = async () => {
    if (!session) return;
    try {
      const data = await api.getDeadlines(session.token);
      setDeadlines(data.deadlines || []);
    } catch (err) {
      handleAuthError(err);
    }
  };

  const runAuditVerify = async () => {
    if (!session || session.role !== 'admin') return;
    setAuditLoading(true);
    try {
      const data = await api.verifyAudit(session.token);
      setAuditResult(data);
    } catch (err) {
      handleAuthError(err);
    } finally {
      setAuditLoading(false);
    }
  };

  const loadInvitations = async () => {
    if (!session || session.role !== 'admin') return;
    try {
      const data = await api.getInvitations(session.token);
      setInvitations(data.invitations || []);
    } catch (err) {
      handleAuthError(err);
    }
  };

  useEffect(() => {
    if (!session) return;
    loadCases();
    loadDeadlines();
  }, [session]);

  useEffect(() => {
    if (!session || session.role !== 'admin') return;
    if (activeTab === 'audit') runAuditVerify();
    if (activeTab === 'team') loadInvitations();
  }, [activeTab]);

  const handleCreateCase = async (e) => {
    e.preventDefault();
    try {
      await api.createCase(session.token, { title: newTitle, reference_code: newRef });
      setNewTitle('');
      setNewRef('');
      setShowNewCase(false);
      setStatusMsg('Expediente creado y registrado en auditoría.');
      await loadCases();
    } catch (err) {
      handleAuthError(err);
    }
  };

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !selectedCase) return;
    setStatusMsg('Cifrando con AES-256-GCM y subiendo...');
    try {
      await api.uploadDocument(session.token, selectedCase.id, file);
      setStatusMsg(`"${file.name}" cifrado y almacenado en bóveda.`);
      await loadDocuments(selectedCase);
    } catch (err) {
      handleAuthError(err);
    } finally {
      e.target.value = '';
    }
  };

  const handleCreateDeadline = async (e) => {
    e.preventDefault();
    if (!dlCaseId || !dlDueAt) return;
    try {
      const isoDate = new Date(dlDueAt).toISOString();
      await api.createDeadline(session.token, dlCaseId, { title: dlTitle, due_at: isoDate });
      setDlTitle('');
      setDlDueAt('');
      setShowNewDeadline(false);
      setStatusMsg('Plazo procesal registrado.');
      await loadDeadlines();
    } catch (err) {
      handleAuthError(err);
    }
  };

  const handleCompleteDeadline = async (deadlineId) => {
    try {
      await api.completeDeadline(session.token, deadlineId);
      setStatusMsg('Plazo marcado como cumplido.');
      await loadDeadlines();
    } catch (err) {
      handleAuthError(err);
    }
  };

  const handleDispatchAlerts = async () => {
    setDispatching(true);
    try {
      const res = await api.dispatchAlerts(session.token, 48);
      setStatusMsg(
        `Alertas procesadas (ventana ${res.window_hours}h): ${res.alerts_sent} correo(s) enviados a Mailpit.`
      );
      await loadDeadlines();
    } catch (err) {
      handleAuthError(err);
    } finally {
      setDispatching(false);
    }
  };

  const handleCreateInvitation = async (e) => {
    e.preventDefault();
    setInviting(true);
    try {
      await api.createInvitation(session.token, { email: inviteEmail, role: inviteRole });
      setStatusMsg(`Invitación enviada a ${inviteEmail} (revisá Mailpit en :8025).`);
      setInviteEmail('');
      await loadInvitations();
    } catch (err) {
      handleAuthError(err);
    } finally {
      setInviting(false);
    }
  };

  // --- VISTA DE ACCESO (Login / Activación por invitación) ---
  if (!session) {
    return (
      <div className="min-h-screen bg-[#0B0D10] flex items-center justify-center p-6 relative overflow-hidden">
        <div className="absolute -top-32 -left-32 w-96 h-96 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute -bottom-32 -right-32 w-96 h-96 bg-slate-400/10 rounded-full blur-3xl pointer-events-none" />

        <div className="w-full max-w-md bg-white/[0.04] backdrop-blur-xl border border-white/10 rounded-2xl p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <div className="w-10 h-10 rounded-xl bg-white text-[#0B0D10] flex items-center justify-center">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-white font-semibold tracking-tight text-lg">Bóveda Legal</h1>
              <p className="text-xs text-zinc-400 font-mono">
                {inviteToken ? 'ACTIVACIÓN DE INVITACIÓN' : 'AES-256-GCM · RLS · SHA-256'}
              </p>
            </div>
          </div>

          <form onSubmit={handleAuthSubmit} className="space-y-4">
            {!inviteToken && (
              <div>
                <label className="block text-xs uppercase tracking-wider text-zinc-400 mb-1.5">
                  Correo institucional
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full bg-white/5 border border-white/10 rounded-lg px-3.5 py-2.5 text-sm text-white placeholder-zinc-500 focus:outline-none focus:border-white/30"
                />
              </div>
            )}

            <div>
              <label className="block text-xs uppercase tracking-wider text-zinc-400 mb-1.5">
                {inviteToken ? 'Definí tu contraseña (mín. 10 caracteres)' : 'Contraseña'}
              </label>
              <input
                type="password"
                required
                minLength={inviteToken ? 10 : undefined}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-white/5 border border-white/10 rounded-lg px-3.5 py-2.5 text-sm text-white placeholder-zinc-500 focus:outline-none focus:border-white/30"
              />
            </div>

            {authError && (
              <p className="text-xs text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-3 py-2">
                {authError}
              </p>
            )}
            {authSuccess && (
              <p className="text-xs text-emerald-400 bg-emerald-500/10 border border-emerald-500/20 rounded-lg px-3 py-2">
                {authSuccess}
              </p>
            )}

            <button
              type="submit"
              disabled={authLoading}
              className="w-full bg-white text-[#0B0D10] font-medium text-sm py-2.5 rounded-lg hover:bg-zinc-200 transition disabled:opacity-50 cursor-pointer"
            >
              {authLoading
                ? 'Procesando...'
                : inviteToken
                ? 'Activar cuenta institucional'
                : 'Ingresar a la bóveda'}
            </button>

            {inviteToken && (
              <button
                type="button"
                onClick={() => {
                  window.history.replaceState({}, '', '/');
                  setInviteToken('');
                  setAuthError('');
                }}
                className="w-full text-xs text-zinc-400 hover:text-white pt-1 cursor-pointer"
              >
                Cancelar y volver al inicio de sesión
              </button>
            )}
          </form>
        </div>
      </div>
    );
  }

  const pendingDeadlinesCount = deadlines.filter((d) => d.status === 'pending').length;

  // --- LAYOUT PRINCIPAL ---
  return (
    <div className="min-h-screen flex bg-[#F8F9FA]">
      {/* Sidebar */}
      <aside className="w-64 bg-[#0B0D10] text-zinc-300 flex flex-col justify-between p-6 shrink-0">
        <div>
          <div className="flex items-center gap-3 mb-10">
            <div className="w-8 h-8 rounded-lg bg-white text-[#0B0D10] flex items-center justify-center">
              <ShieldCheck className="w-4 h-4" />
            </div>
            <span className="text-white font-semibold tracking-tight">Bóveda Legal</span>
          </div>

          <nav className="space-y-1.5 text-sm">
            <button
              onClick={() => setActiveTab('cases')}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg transition cursor-pointer ${
                activeTab === 'cases'
                  ? 'bg-white/10 text-white font-medium'
                  : 'text-zinc-400 hover:text-white hover:bg-white/5'
              }`}
            >
              <FolderLock className="w-4 h-4" />
              Expedientes
            </button>

            <button
              onClick={() => setActiveTab('deadlines')}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg transition cursor-pointer ${
                activeTab === 'deadlines'
                  ? 'bg-white/10 text-white font-medium'
                  : 'text-zinc-400 hover:text-white hover:bg-white/5'
              }`}
            >
              <span className="flex items-center gap-3">
                <CalendarClock className="w-4 h-4" />
                Plazos procesales
              </span>
              {pendingDeadlinesCount > 0 && (
                <span className="text-[11px] font-mono bg-amber-500/20 text-amber-300 px-1.5 py-0.5 rounded">
                  {pendingDeadlinesCount}
                </span>
              )}
            </button>

            {session.role === 'admin' && (
              <>
                <button
                  onClick={() => setActiveTab('audit')}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg transition cursor-pointer ${
                    activeTab === 'audit'
                      ? 'bg-white/10 text-white font-medium'
                      : 'text-zinc-400 hover:text-white hover:bg-white/5'
                  }`}
                >
                  <ShieldCheck className="w-4 h-4" />
                  Auditoría SHA-256
                </button>

                <button
                  onClick={() => setActiveTab('team')}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg transition cursor-pointer ${
                    activeTab === 'team'
                      ? 'bg-white/10 text-white font-medium'
                      : 'text-zinc-400 hover:text-white hover:bg-white/5'
                  }`}
                >
                  <Users className="w-4 h-4" />
                  Equipo
                </button>
              </>
            )}
          </nav>
        </div>

        <div className="pt-6 border-t border-white/10">
          <p className="text-xs text-white truncate">{session.email}</p>
          <p className="text-[11px] font-mono uppercase tracking-wider text-emerald-400 mt-0.5 mb-4">
            rol: {session.role}
          </p>
          <button
            onClick={() => handleLogout()}
            className="w-full flex items-center justify-center gap-2 text-xs font-medium text-zinc-300 hover:text-white bg-white/5 hover:bg-white/10 border border-white/10 py-2 rounded-lg transition cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Cerrar sesión
          </button>
        </div>
      </aside>

      {/* Contenido principal (ancho completo ajustado) */}
      <main className="flex-1 min-w-0 px-8 py-8 lg:px-12 lg:py-10">
        <div className="w-full max-w-[1600px] mx-auto">
          {/* Barra superior de sesión */}
          <div className="flex items-center justify-between mb-6 text-xs text-zinc-500">
            <span className="font-mono uppercase tracking-widest">
              Espacio aislado por PostgreSQL RLS
            </span>
            <div className="flex items-center gap-3">
              <span className="font-mono text-zinc-600">{session.email}</span>
              <button
                onClick={() => handleLogout()}
                className="flex items-center gap-1.5 border border-zinc-200 bg-white hover:border-zinc-400 text-zinc-700 px-3 py-1.5 rounded-lg transition cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Salir
              </button>
            </div>
          </div>

          {statusMsg && (
            <div
              className={`mb-6 flex items-center justify-between text-xs font-mono border px-4 py-3 rounded-lg ${
                statusMsg.type === 'error'
                  ? 'bg-red-50 border-red-200 text-red-700'
                  : statusMsg.type === 'success'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                  : 'bg-white border-zinc-200 text-zinc-700'
              }`}
            >
              <span className="flex items-center gap-2">
                {statusMsg.type === 'error' && <ShieldAlert className="w-4 h-4 shrink-0 text-red-600" />}
                {statusMsg.type === 'success' && <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600" />}
                {typeof statusMsg === 'string' ? statusMsg : statusMsg.text}
              </span>
              <button
                onClick={() => setStatusMsg(null)}
                className="opacity-60 hover:opacity-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* ==================== TAB 1: EXPEDIENTES ==================== */}
          {activeTab === 'cases' && (
            <>
              <header className="flex items-end justify-between pb-6 mb-8 border-b border-zinc-200">
                <h2 className="text-3xl font-semibold tracking-tight text-zinc-900">Expedientes</h2>
                <button
                  onClick={() => setShowNewCase(true)}
                  className="flex items-center gap-2 bg-[#0B0D10] text-white text-sm font-medium px-4 py-2.5 rounded-lg hover:bg-zinc-800 transition cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                  Nuevo expediente
                </button>
              </header>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
                <section className="lg:col-span-5 space-y-3">
                  {cases.map((c) => {
                    const active = selectedCase?.id === c.id;
                    return (
                      <button
                        key={c.id}
                        onClick={() => loadDocuments(c)}
                        className={`w-full text-left p-5 rounded-xl border transition cursor-pointer ${
                          active
                            ? 'bg-white border-zinc-900 shadow-sm'
                            : 'bg-white border-zinc-200 hover:border-zinc-400'
                        }`}
                      >
                        <div className="flex items-center justify-between mb-1.5">
                          <span className="text-xs font-mono text-zinc-500">
                            {c.reference_code || 'SIN-REF'}
                          </span>
                          <span className="text-[11px] font-mono text-zinc-400">
                            {c.created_at.slice(0, 10)}
                          </span>
                        </div>
                        <p className="font-medium text-zinc-900">{c.title}</p>
                        <p className="text-[11px] font-mono text-zinc-400 mt-2 truncate">{c.id}</p>
                      </button>
                    );
                  })}
                </section>

                <section className="lg:col-span-7">
                  {!selectedCase ? (
                    <div className="h-64 bg-white border border-dashed border-zinc-300 rounded-xl flex flex-col items-center justify-center text-zinc-400 text-sm">
                      <Lock className="w-6 h-6 mb-2 text-zinc-300" />
                      Seleccioná un expediente para inspeccionar su bóveda cifrada
                    </div>
                  ) : (
                    <div className="bg-white border border-zinc-200 rounded-xl p-6">
                      <div className="flex items-start justify-between gap-4 pb-5 mb-5 border-b border-zinc-100">
                        <div>
                          <span className="text-xs font-mono text-zinc-500">
                            {selectedCase.reference_code}
                          </span>
                          <h3 className="text-lg font-semibold text-zinc-900">
                            {selectedCase.title}
                          </h3>
                        </div>

                        <label className="flex items-center gap-2 bg-zinc-100 hover:bg-zinc-200 text-zinc-900 text-xs font-medium px-3.5 py-2 rounded-lg transition cursor-pointer shrink-0">
                          <Upload className="w-3.5 h-3.5" />
                          Subir documento
                          <input type="file" className="hidden" onChange={handleFileUpload} />
                        </label>
                      </div>

                      {loadingDocs ? (
                        <p className="text-sm text-zinc-400">Cargando documentos...</p>
                      ) : documents.length === 0 ? (
                        <p className="text-sm text-zinc-400">
                          Todavía no hay documentos cifrados en este expediente.
                        </p>
                      ) : (
                        <ul className="divide-y divide-zinc-100">
                          {documents.map((doc) => (
                            <li
                              key={doc.id}
                              className="py-3.5 flex items-center justify-between gap-4"
                            >
                              <div className="min-w-0">
                                <div className="flex items-center gap-2">
                                  <FileText className="w-4 h-4 text-zinc-400 shrink-0" />
                                  <p className="text-sm font-medium text-zinc-900 truncate">
                                    {doc.filename}
                                  </p>
                                </div>
                                <p className="text-[11px] font-mono text-zinc-400 mt-1 truncate">
                                  SHA-256: {doc.sha256.slice(0, 24)}… · {doc.size_bytes} B
                                </p>
                              </div>

                              <button
                                onClick={() =>
                                  api.downloadDocument(session.token, doc.id, doc.filename)
                                }
                                className="flex items-center gap-1.5 text-xs font-medium text-zinc-700 hover:text-zinc-950 border border-zinc-200 hover:border-zinc-400 px-3 py-1.5 rounded-lg transition cursor-pointer shrink-0"
                              >
                                <Download className="w-3.5 h-3.5" />
                                Descifrar
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </section>
              </div>
            </>
          )}

          {/* ==================== TAB 2: PLAZOS PROCESALES ==================== */}
          {activeTab === 'deadlines' && (
            <>
              <header className="flex flex-wrap items-end justify-between gap-4 pb-6 mb-8 border-b border-zinc-200">
                <h2 className="text-3xl font-semibold tracking-tight text-zinc-900">
                  Plazos procesales
                </h2>
                <div className="flex items-center gap-3">
                  {session.role === 'admin' && (
                    <button
                      onClick={handleDispatchAlerts}
                      disabled={dispatching}
                      className="flex items-center gap-2 bg-white border border-zinc-300 text-zinc-900 text-sm font-medium px-4 py-2.5 rounded-lg hover:border-zinc-900 transition cursor-pointer disabled:opacity-50"
                    >
                      <Send className="w-4 h-4" />
                      {dispatching ? 'Enviando...' : 'Despachar alertas (48h)'}
                    </button>
                  )}
                  <button
                    onClick={() => setShowNewDeadline(true)}
                    className="flex items-center gap-2 bg-[#0B0D10] text-white text-sm font-medium px-4 py-2.5 rounded-lg hover:bg-zinc-800 transition cursor-pointer"
                  >
                    <Plus className="w-4 h-4" />
                    Nuevo plazo
                  </button>
                </div>
              </header>

              {deadlines.length === 0 ? (
                <div className="bg-white border border-dashed border-zinc-300 rounded-xl p-12 text-center text-sm text-zinc-400">
                  No hay plazos procesales registrados.
                </div>
              ) : (
                <div className="bg-white border border-zinc-200 rounded-xl divide-y divide-zinc-100">
                  {deadlines.map((dl) => {
                    const isCompleted = dl.status === 'completed';
                    return (
                      <div
                        key={dl.id}
                        className="p-5 flex flex-wrap items-center justify-between gap-4"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2.5 mb-1">
                            <span
                              className={`inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded-full ${
                                isCompleted
                                  ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                  : 'bg-amber-50 text-amber-700 border border-amber-200'
                              }`}
                            >
                              {isCompleted ? (
                                <CheckCircle2 className="w-3 h-3" />
                              ) : (
                                <Clock className="w-3 h-3" />
                              )}
                              {isCompleted ? 'cumplido' : 'pendiente'}
                            </span>
                            <span className="text-xs text-zinc-500 truncate">{dl.case_title}</span>
                          </div>
                          <p
                            className={`font-medium ${
                              isCompleted ? 'line-through text-zinc-400' : 'text-zinc-900'
                            }`}
                          >
                            {dl.title}
                          </p>
                          <p className="text-xs font-mono text-zinc-400 mt-1">
                            Vence: {new Date(dl.due_at).toLocaleString('es-AR')}
                            {dl.notified_at ? ' · Notificado por email' : ''}
                          </p>
                        </div>

                        {!isCompleted && (
                          <button
                            onClick={() => handleCompleteDeadline(dl.id)}
                            className="flex items-center gap-1.5 text-xs font-medium text-emerald-700 bg-emerald-50 hover:bg-emerald-100 border border-emerald-200 px-3 py-1.5 rounded-lg transition cursor-pointer"
                          >
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            Marcar cumplido
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {/* ==================== TAB 3: AUDITORÍA SHA-256 (ADMIN) ==================== */}
          {activeTab === 'audit' && session.role === 'admin' && (
            <>
              <header className="flex items-end justify-between pb-6 mb-8 border-b border-zinc-200">
                <h2 className="text-3xl font-semibold tracking-tight text-zinc-900">
                  Auditoría criptográfica
                </h2>
                <button
                  onClick={runAuditVerify}
                  disabled={auditLoading}
                  className="flex items-center gap-2 bg-[#0B0D10] text-white text-sm font-medium px-4 py-2.5 rounded-lg hover:bg-zinc-800 transition cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-4 h-4 ${auditLoading ? 'animate-spin' : ''}`} />
                  {auditLoading ? 'Verificando...' : 'Verificar cadena ahora'}
                </button>
              </header>

              {auditResult && (
                <div
                  className={`rounded-2xl border p-8 ${
                    auditResult.valid
                      ? 'bg-emerald-50/60 border-emerald-200'
                      : 'bg-red-50/70 border-red-200'
                  }`}
                >
                  <div className="flex items-center gap-3 mb-6">
                    {auditResult.valid ? (
                      <ShieldCheck className="w-8 h-8 text-emerald-600" />
                    ) : (
                      <ShieldAlert className="w-8 h-8 text-red-600" />
                    )}
                    <div>
                      <h3
                        className={`text-lg font-semibold ${
                          auditResult.valid ? 'text-emerald-950' : 'text-red-950'
                        }`}
                      >
                        {auditResult.valid
                          ? 'Cadena de custodia íntegra'
                          : 'Alerta: manipulación detectada en audit_logs'}
                      </h3>
                      <p
                        className={`text-xs font-mono ${
                          auditResult.valid ? 'text-emerald-700' : 'text-red-700'
                        }`}
                      >
                        HTTP {auditResult.status} · {auditResult.checked_entries} registro(s)
                        verificados
                      </p>
                    </div>
                  </div>

                  {auditResult.valid ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                      <div className="bg-white/80 border border-emerald-200/70 rounded-xl p-4">
                        <p className="text-zinc-400 uppercase mb-1">Tenant UUID</p>
                        <p className="text-zinc-900 break-all">{auditResult.tenant_id}</p>
                      </div>
                      <div className="bg-white/80 border border-emerald-200/70 rounded-xl p-4">
                        <p className="text-zinc-400 uppercase mb-1">Head Hash (SHA-256)</p>
                        <p className="text-zinc-900 break-all">{auditResult.head_hash}</p>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-3 text-xs font-mono">
                      <div className="bg-white/90 border border-red-200 rounded-xl p-4">
                        <p className="text-red-600 font-semibold mb-1">
                          Ruptura en fila ID #{auditResult.broken_at_id}
                        </p>
                        <p className="text-zinc-700">{auditResult.reason}</p>
                      </div>
                      <div className="bg-white/90 border border-red-200 rounded-xl p-4 space-y-2">
                        <p className="text-zinc-500">
                          Esperado:{' '}
                          <span className="text-zinc-900 break-all">
                            {auditResult.expected_entry_hash || auditResult.expected_prev_hash}
                          </span>
                        </p>
                        <p className="text-zinc-500">
                          Encontrado:{' '}
                          <span className="text-red-700 break-all">
                            {auditResult.actual_entry_hash || auditResult.actual_prev_hash}
                          </span>
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}

          {/* ==================== TAB 4: EQUIPO / INVITACIONES (ADMIN) ==================== */}
          {activeTab === 'team' && session.role === 'admin' && (
            <>
              <header className="pb-6 mb-8 border-b border-zinc-200">
                <h2 className="text-3xl font-semibold tracking-tight text-zinc-900">
                  Equipo e invitaciones
                </h2>
                <p className="text-sm text-zinc-500 mt-1">
                  Solo se aceptan correos pertenecientes a los dominios autorizados del estudio.
                </p>
              </header>

              <form
                onSubmit={handleCreateInvitation}
                className="bg-white border border-zinc-200 rounded-xl p-6 mb-8 flex flex-wrap items-end gap-4"
              >
                <div className="flex-1 min-w-[240px]">
                  <label className="block text-xs font-medium text-zinc-600 mb-1.5">
                    Correo institucional
                  </label>
                  <input
                    type="email"
                    required
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder="socio@norte.com"
                    className="w-full border border-zinc-200 rounded-lg px-3.5 py-2 text-sm focus:outline-none focus:border-zinc-900"
                  />
                </div>

                <div className="w-48">
                  <label className="block text-xs font-medium text-zinc-600 mb-1.5">Rol</label>
                  <select
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value)}
                    className="w-full border border-zinc-200 rounded-lg px-3 py-2 text-sm bg-white focus:outline-none focus:border-zinc-900"
                  >
                    <option value="lawyer">lawyer (Abogado)</option>
                    <option value="admin">admin (Administrador)</option>
                  </select>
                </div>

                <button
                  type="submit"
                  disabled={inviting}
                  className="flex items-center gap-2 bg-[#0B0D10] text-white text-sm font-medium px-4 py-2 rounded-lg hover:bg-zinc-800 transition cursor-pointer disabled:opacity-50"
                >
                  <Mail className="w-4 h-4" />
                  {inviting ? 'Enviando...' : 'Enviar invitación'}
                </button>
              </form>

              {invitations.length === 0 ? (
                <div className="bg-white border border-dashed border-zinc-300 rounded-xl p-12 text-center text-sm text-zinc-400">
                  Todavía no enviaste invitaciones.
                </div>
              ) : (
                <div className="bg-white border border-zinc-200 rounded-xl divide-y divide-zinc-100">
                  {invitations.map((inv) => {
                    const statusLabel = inv.accepted_at
                      ? 'aceptada'
                      : inv.expired
                      ? 'expirada'
                      : 'pendiente';
                    const badgeClass = inv.accepted_at
                      ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      : inv.expired
                      ? 'bg-red-50 text-red-700 border-red-200'
                      : 'bg-amber-50 text-amber-700 border-amber-200';
                    return (
                      <div
                        key={inv.id}
                        className="p-5 flex flex-wrap items-center justify-between gap-4"
                      >
                        <div>
                          <div className="flex items-center gap-2.5">
                            <p className="font-medium text-zinc-900">{inv.email}</p>
                            <span className="text-[11px] font-mono uppercase text-zinc-500 bg-zinc-100 px-2 py-0.5 rounded">
                              {inv.role}
                            </span>
                          </div>
                          <p className="text-xs font-mono text-zinc-400 mt-1">
                            Vence: {new Date(inv.expires_at).toLocaleString('es-AR')}
                          </p>
                        </div>

                        <span
                          className={`text-[11px] font-mono px-2.5 py-1 rounded-full border ${badgeClass}`}
                        >
                          {statusLabel}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          )}
        </div>
      </main>

      {/* Modal Nuevo Expediente */}
      {showNewCase && (
        <div className="fixed inset-0 bg-black/40 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-white/95 backdrop-blur-md border border-zinc-200 rounded-2xl w-full max-w-md p-6 shadow-xl">
            <div className="flex items-center justify-between mb-5">
              <h3 className="font-semibold text-zinc-900">Nuevo expediente</h3>
              <button
                onClick={() => setShowNewCase(false)}
                className="text-zinc-400 hover:text-zinc-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateCase} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-zinc-600 mb-1">
                  Carátula / Título
                </label>
                <input
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="Ej: Escritura Compraventa Inmueble 14"
                  className="w-full border border-zinc-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-zinc-900"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-zinc-600 mb-1">
                  Código de referencia
                </label>
                <input
                  value={newRef}
                  onChange={(e) => setNewRef(e.target.value)}
                  placeholder="EXP-2026-300"
                  className="w-full border border-zinc-200 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:border-zinc-900"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowNewCase(false)}
                  className="px-4 py-2 text-sm text-zinc-600 hover:text-zinc-900"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-sm font-medium bg-[#0B0D10] text-white rounded-lg hover:bg-zinc-800 cursor-pointer"
                >
                  Crear expediente
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modal Nuevo Plazo Procesal */}
      {showNewDeadline && (
        <div className="fixed inset-0 bg-black/40 backdrop-blur-sm flex items-center justify-center p-4 z-50">
          <div className="bg-white/95 backdrop-blur-md border border-zinc-200 rounded-2xl w-full max-w-md p-6 shadow-xl">
            <div className="flex items-center justify-between mb-5">
              <h3 className="font-semibold text-zinc-900">Nuevo plazo procesal</h3>
              <button
                onClick={() => setShowNewDeadline(false)}
                className="text-zinc-400 hover:text-zinc-700"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateDeadline} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-zinc-600 mb-1">Expediente</label>
                <select
                  required
                  value={dlCaseId}
                  onChange={(e) => setDlCaseId(e.target.value)}
                  className="w-full border border-zinc-200 rounded-lg px-3 py-2 text-sm bg-white focus:outline-none focus:border-zinc-900"
                >
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.reference_code ? `${c.reference_code} — ` : ''}
                      {c.title}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-zinc-600 mb-1">
                  Descripción del vencimiento
                </label>
                <input
                  required
                  value={dlTitle}
                  onChange={(e) => setDlTitle(e.target.value)}
                  placeholder="Ej: Presentar recurso de apelación"
                  className="w-full border border-zinc-200 rounded-lg px-3 py-2 text-sm focus:outline-none focus:border-zinc-900"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-zinc-600 mb-1">
                  Fecha y hora límite
                </label>
                <input
                  type="datetime-local"
                  required
                  value={dlDueAt}
                  onChange={(e) => setDlDueAt(e.target.value)}
                  className="w-full border border-zinc-200 rounded-lg px-3 py-2 text-sm font-mono focus:outline-none focus:border-zinc-900"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowNewDeadline(false)}
                  className="px-4 py-2 text-sm text-zinc-600 hover:text-zinc-900"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-sm font-medium bg-[#0B0D10] text-white rounded-lg hover:bg-zinc-800 cursor-pointer"
                >
                  Guardar plazo
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}