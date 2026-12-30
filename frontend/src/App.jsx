import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import CustodyPdfButton from './components/CustodyPdfButton';
import ExportZipButton from './components/ExportZipButton';
import BusinessDaysCalculator from './components/BusinessDaysCalculator';

const API_BASE = import.meta.env.VITE_API_URL || "http://127.0.0.1:8080";
const MAX_UPLOAD_BYTES = 25 * 1024 * 1024;
const AUDIT_PAGE_SIZE = 20;
const EMPTY_AUDIT_FILTERS = { action: "", actor_id: "", from: "", to: "" };

const TEMPLATE_AUTO_VARS = [
  { key: "caratula", label: "Carátula del expediente", kind: "text", desc: "Carátula del expediente seleccionado" },
  { key: "referencia", label: "Código de referencia", kind: "text", desc: "Código de referencia del expediente" },
  { key: "cliente", label: "Nombre del cliente", kind: "text", desc: "Nombre del último cliente con enlace activo" },
  { key: "dni", label: "DNI del cliente", kind: "dni", desc: "DNI del cliente (7–8 dígitos)" },
  { key: "fecha", label: "Fecha del escrito", kind: "date", desc: "Fecha actual (DD/MM/AAAA)" },
  { key: "abogado", label: "Abogado firmante", kind: "text", desc: "Nombre o correo del profesional" },
  { key: "abogado_dni", label: "DNI del abogado", kind: "dni", desc: "DNI cargado en Mi cuenta" },
  { key: "abogado_email", label: "Correo del abogado", kind: "email", desc: "Correo institucional del profesional" },
  { key: "estudio", label: "Nombre del estudio", kind: "text", desc: "Nombre del estudio jurídico" },
];

function sanitizeCuitInput(raw) {
  return String(raw || "").replace(/\D/g, "").slice(0, 11);
}

function formatIsoDateToDmy(isoDate) {
  const m = String(isoDate || "").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  return m ? `${m[3]}/${m[2]}/${m[1]}` : isoDate;
}

function extractDownloadFilename(contentDisposition, fallback) {
  const match = String(contentDisposition || "").match(/filename="?([^";]+)"?/i);
  return match && match[1] ? match[1] : fallback;
}

const PROFILE_AUTO_VARS = new Set([
  "fecha",
  "fecha_utc",
  "abogado",
  "abogado_email",
  "abogado_dni",
  "estudio",
]);

const CASE_AUTO_VARS = new Set([
  "caratula",
  "expediente",
  "cliente",
  "dni",
  "cliente_dni",
  "cuit",
  "cliente_cuit",
  "cliente_email",
]);

function getTemplateVarMeta(rawKey) {
  const key = String(rawKey || "").toLowerCase().trim();
  const known = TEMPLATE_AUTO_VARS.find((v) => v.key === key);
  if (known) return known;

  const humanLabel = key
    .replace(/[_-]+/g, " ")
    .replace(/^\w/, (c) => c.toUpperCase());

  if (key.includes("dni")) return { key, label: humanLabel, kind: "dni", desc: "" };
  if (key.includes("cuit") || key.includes("cuil")) return { key, label: humanLabel, kind: "cuit", desc: "" };
  if (key.includes("fecha")) return { key, label: humanLabel, kind: "date", desc: "" };
  if (key.includes("email") || key.includes("correo")) return { key, label: humanLabel, kind: "email", desc: "" };
  return { key, label: humanLabel, kind: "text", desc: "" };
}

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

function isIsoExpired(iso) {
  if (!iso) return false;
  const ts = new Date(iso).getTime();
  return !Number.isNaN(ts) && ts <= Date.now();
}

function sanitizeDniInput(raw) {
  return String(raw || "").replace(/\D/g, "").slice(0, 8);
}

function isValidOptionalDni(dni) {
  return dni === "" || (dni.length >= 7 && dni.length <= 8 && /^\d+$/.test(dni));
}

function getInitials(fullName, email) {
  const cleanName = (fullName || "").trim();
  if (cleanName) {
    const parts = cleanName.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) {
      return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    }
    return cleanName.slice(0, 2).toUpperCase();
  }
  const cleanEmail = (email || "").trim();
  if (cleanEmail) {
    return cleanEmail.slice(0, 2).toUpperCase();
  }
  return "LA";
}

function safeHeaderFilename(rawName) {
  const fallback = `documento_${Date.now()}.bin`;
  const clean = (rawName || fallback)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^\x20-\x7E]/g, "_")
    .replace(/[\\/:*?"<>|\r\n]/g, "_")
    .trim();
  return clean || fallback;
}

function extractFilenameFromDisposition(headerValue, fallback) {
  if (!headerValue) return fallback;
  const match = headerValue.match(/filename="?([^"]+)"?/i);
  return match && match[1] ? match[1] : fallback;
}

async function parseJsonSafe(res) {
  const text = await res.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { error: `Respuesta inesperada del servidor (HTTP ${res.status}).` };
  }
}

async function copyTextToClipboard(text) {
  if (!text) return false;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback para contextos HTTP en red local
    }
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    textarea.remove();
    return ok;
  } catch {
    return false;
  }
}

function compressImageToDataUrl(file, targetSize = 256) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("No se pudo leer el archivo de imagen."));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error("El archivo seleccionado no es una imagen válida."));
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = targetSize;
        canvas.height = targetSize;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          reject(new Error("No se pudo procesar la imagen en el navegador."));
          return;
        }
        const side = Math.min(img.width, img.height);
        const sx = (img.width - side) / 2;
        const sy = (img.height - side) / 2;
        ctx.drawImage(img, sx, sy, side, side, 0, 0, targetSize, targetSize);
        const dataUrl = canvas.toDataURL("image/jpeg", 0.85);
        resolve(dataUrl);
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  });
}

// --- Iconos SVG inline (sin dependencias externas) ---
function MenuIcon({ className = "h-6 w-6" }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
      <path d="M4 7h16M4 12h16M4 17h16" />
    </svg>
  );
}

function CloseIcon({ className = "h-5 w-5" }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
      <path d="M6 6l12 12M18 6L6 18" />
    </svg>
  );
}

function UploadIcon({ className = "h-4 w-4" }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 16V4m0 0l-4 4m4-4l4 4" />
      <path d="M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2" />
    </svg>
  );
}

function CameraIcon({ className = "h-4 w-4" }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M4 8a2 2 0 012-2h2l1.5-2h5L16 6h2a2 2 0 012 2v10a2 2 0 01-2 2H6a2 2 0 01-2-2V8z" />
      <circle cx="12" cy="13" r="3.5" />
    </svg>
  );
}

function SearchIcon({ className = "h-4 w-4" }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
      <circle cx="11" cy="11" r="7" />
      <path d="M20 20l-3.5-3.5" />
    </svg>
  );
}

function UserAvatar({ name, email, avatarData, size = "md", dark = false }) {
  const sizeClass =
    size === "lg"
      ? "h-16 w-16 text-lg"
      : size === "sm"
      ? "h-9 w-9 text-xs"
      : "h-10 w-10 text-sm";

  if (avatarData) {
    return (
      <img
        src={avatarData}
        alt={name || email || "Avatar"}
        className={`${sizeClass} shrink-0 rounded-full object-cover border ${
          dark ? "border-[#C2A66B]/40" : "border-[#D8D4C8]"
        }`}
      />
    );
  }

  return (
    <div
      className={`${sizeClass} shrink-0 rounded-full flex items-center justify-center font-semibold tracking-wide border ${
        dark
          ? "bg-[#3E5236]/45 text-[#E9E3D0] border-[#C2A66B]/35"
          : "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
      }`}
    >
      {getInitials(name, email)}
    </div>
  );
}

function accessBadge(level) {
  switch (level) {
    case "owner":
      return {
        label: "Propietario",
        cls: "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]",
      };
    case "emergency_owner":
      return {
        label: "Propietario de emergencia",
        cls: "bg-[#F9ECEE] text-[#7D222D] border-[#E3C1C6]",
      };
    case "editor":
      return {
        label: "Editor",
        cls: "bg-[#FBF6EB] text-[#855D1B] border-[#E8D6B3]",
      };
    case "viewer":
      return {
        label: "Observador",
        cls: "bg-[#F2F1EC] text-[#4E544D] border-[#D8D4C8]",
      };
    default:
      return {
        label: "Sin acceso",
        cls: "bg-[#F2F1EC] text-[#4A5049] border-[#DCD8CC]",
      };
  }
}

const AUDIT_ACTION_META = {
  "case.emergency_access_granted": { label: "Acceso de emergencia activado", critical: true },
  "case.emergency_access_ended": { label: "Emergencia finalizada", critical: false },
  "case.created": { label: "Expediente creado", critical: false },
  "case.closed": { label: "Expediente cerrado", critical: false },
  "case.client_status_updated": { label: "Estado para cliente actualizado", critical: false },
  "case.permission_granted": { label: "Permiso otorgado", critical: false },
  "case.permission_revoked": { label: "Permiso revocado", critical: false },
  "document.uploaded": { label: "Documento subido", critical: false },
  "document.downloaded": { label: "Documento descargado", critical: false },
  "document.updated": { label: "Documento reemplazado", critical: false },
  "document.deleted": { label: "Documento eliminado", critical: true },
  "document.visibility_updated": { label: "Visibilidad de cliente modificada", critical: false },
  "portal.link_created": { label: "Enlace de portal creado", critical: false },
  "portal.link_revoked": { label: "Enlace de portal revocado", critical: false },
  "portal.accessed": { label: "Portal abierto por cliente", critical: false },
  "portal.document_downloaded": { label: "Descarga desde portal cliente", critical: false },
  "template.created": { label: "Plantilla creada", critical: false },
  "template.updated": { label: "Plantilla actualizada", critical: false },
  "template.deleted": { label: "Plantilla eliminada", critical: true },
  "template.rendered": { label: "Escrito generado desde plantilla", critical: false },
  "deadline.created": { label: "Plazo agendado", critical: false },
  "deadline.completed": { label: "Plazo cumplido", critical: false },
  "deadline.alert_sent": { label: "Alerta de plazo enviada", critical: false },
  "tenant.domain_added": { label: "Dominio autorizado agregado", critical: false },
  "tenant.domain_removed": { label: "Dominio autorizado eliminado", critical: true },
  "invitation.created": { label: "Invitación enviada", critical: false },
  "user.activated": { label: "Cuenta activada", critical: false },
  "user.password_changed": { label: "Contraseña cambiada", critical: false },
  "user.profile_updated": { label: "Perfil actualizado", critical: false },
  "user.registered": { label: "Usuario registrado", critical: false },
};

function getAuditActionMeta(action) {
  if (AUDIT_ACTION_META[action]) return AUDIT_ACTION_META[action];
  if (action === "user.invited") return { label: "Invitación enviada", critical: false };
  return { label: action || "Evento", critical: false };
}

function getAuditActorDisplay(log) {
  if (log.actor_name) return log.actor_name;
  if (log.actor_email) return log.actor_email;
  if (log.action === "portal.accessed" || log.action === "portal.document_downloaded") {
    return "Cliente (Portal)";
  }
  return "Sistema (Worker)";
}

// ============================================================================
// PORTAL DE CLIENTE "CERO FRICCION" (MODO OBSERVADOR SIN CUENTA — ITEM 16)
// ============================================================================
function ClientPortalView({ portalToken, onExit }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [portalData, setPortalData] = useState(null);
  const [downloadingId, setDownloadingId] = useState("");

  useEffect(() => {
    let active = true;
    const loadPortal = async () => {
      setLoading(true);
      setError("");
      try {
        const res = await fetch(`${API_BASE}/portal/${encodeURIComponent(portalToken)}`, {
          method: "GET",
          referrerPolicy: "no-referrer",
          cache: "no-store",
        });
        const data = await parseJsonSafe(res);
        if (!res.ok) {
          throw new Error(data.error || "El enlace es inválido, fue revocado o ya expiró.");
        }
        if (active) setPortalData(data);
      } catch (err) {
        if (active) setError(err.message || "No se pudo consultar el portal del cliente.");
      } finally {
        if (active) setLoading(false);
      }
    };
    loadPortal();
    return () => {
      active = false;
    };
  }, [portalToken]);

  const handlePortalDownload = async (doc) => {
    setError("");
    setNotice("");
    setDownloadingId(doc.id);
    try {
      const res = await fetch(
        `${API_BASE}/portal/${encodeURIComponent(portalToken)}/documents/${doc.id}`,
        {
          method: "GET",
          referrerPolicy: "no-referrer",
          cache: "no-store",
        }
      );
      if (!res.ok) {
        const data = await parseJsonSafe(res);
        throw new Error(data.error || "No se pudo descargar el documento.");
      }
      const watermarked = res.headers.get("X-Document-Watermarked") === "true";
      const downloadName = extractFilenameFromDisposition(
        res.headers.get("Content-Disposition"),
        doc.filename || "documento"
      );
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = downloadName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);

      if (watermarked) {
        setNotice(`"${downloadName}" descargado con marca de agua de trazabilidad.`);
      }
    } catch (err) {
      setError(err.message || "No se pudo descargar el documento.");
    } finally {
      setDownloadingId("");
    }
  };

  return (
    <div className="min-h-screen bg-[#F7F6F2] text-[#1C1E1C] flex flex-col">
      <header className="bg-[#121614] text-[#F7F6F2] border-b border-white/10">
        <div className="max-w-4xl mx-auto px-4 sm:px-6 py-4 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <p className="text-[11px] uppercase tracking-[0.22em] text-[#C2A66B]">
              Portal de consulta de cliente · Solo lectura
            </p>
            <div className="flex flex-wrap items-baseline gap-2.5 mt-0.5">
              <h1 className="font-editorial text-3xl font-medium text-[#F7F6F2]">Lacre</h1>
              {portalData?.tenant_name && (
                <span className="text-sm text-[#C9CFC7] truncate">
                  · {portalData.tenant_name}
                </span>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onExit}
            className="shrink-0 rounded-xl border border-white/15 bg-white/[0.05] hover:bg-white/[0.12] px-3.5 py-2 text-xs font-medium text-[#E6EAE4] transition-colors cursor-pointer"
          >
            Acceso del estudio
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-4xl w-full mx-auto px-4 sm:px-6 py-6 sm:py-10 space-y-6">
        {loading ? (
          <div className="rounded-2xl border border-[#E4E1D8] bg-white p-8 text-center">
            <p className="text-base text-[#444A43]">Verificando enlace seguro...</p>
          </div>
        ) : error && !portalData ? (
          <div className="rounded-2xl border border-[#E3C1C6] bg-[#F9ECEE] p-6 sm:p-8 space-y-3">
            <h2 className="font-editorial text-2xl sm:text-3xl font-medium text-[#7D222D]">
              Enlace no disponible
            </h2>
            <p className="text-[15px] text-[#6E232C]">{error}</p>
            <p className="text-sm text-[#6E232C]/85">
              Si necesitás volver a consultar el expediente, solicitale un nuevo enlace temporal a tu abogado.
            </p>
          </div>
        ) : (
          <>
            {error && (
              <div className="rounded-xl border border-[#E3C1C6] bg-[#F9ECEE] px-4 py-3 text-sm text-[#7D222D]">
                {error}
              </div>
            )}
            {notice && (
              <div className="rounded-xl border border-[#C8D4C2] bg-[#EEF2EB] px-4 py-3 text-sm text-[#3E5236]">
                {notice}
              </div>
            )}

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-7 space-y-4 shadow-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="inline-block rounded-md border border-[#C8D4C2] bg-[#EEF2EB] px-2.5 py-0.5 text-xs font-semibold text-[#3E5236]">
                  {portalData?.case?.status === "closed" ? "Expediente cerrado" : "Expediente en curso"}
                </span>
                <span className="text-xs text-[#4A5049]">
                  Enlace vigente hasta:{" "}
                  <strong className="font-code font-medium text-[#1C1E1C]">
                    {formatDateTime(portalData?.expires_at)}
                  </strong>
                </span>
              </div>

              <div>
                {portalData?.client_name && (
                  <p className="text-sm text-[#444A43]">
                    Hola, <strong className="font-medium text-[#1C1E1C]">{portalData.client_name}</strong>
                  </p>
                )}
                <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C] mt-1 break-words">
                  {portalData?.case?.title}
                </h2>
                {portalData?.case?.reference_code && (
                  <p className="mt-2 inline-block font-code text-xs rounded-md border border-[#DCD8CC] bg-[#FCFBF9] px-2.5 py-1 text-[#3B403A]">
                    Referencia: {portalData.case.reference_code}
                  </p>
                )}
              </div>

              <div className="rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] p-4 sm:p-5">
                <p className="text-xs uppercase tracking-wider text-[#4A5049] font-medium">
                  Estado actual informado por el estudio
                </p>
                <p className="mt-1.5 text-base text-[#1C1E1C] whitespace-pre-wrap leading-relaxed">
                  {portalData?.case?.client_status_note || "En trámite"}
                </p>
              </div>
            </section>

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-7 space-y-4">
              <div>
                <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                  Documentación compartida ({portalData?.documents?.length || 0})
                </h3>
                <p className="text-sm text-[#444A43] mt-0.5">
                  Solo se muestran los archivos habilitados por tu abogado. Los PDFs se descargan con sello de trazabilidad.
                </p>
              </div>

              {!portalData?.documents?.length ? (
                <p className="text-[15px] text-[#4A5049] py-2">
                  Por el momento no hay documentos compartidos para descarga en este expediente.
                </p>
              ) : (
                <div className="space-y-3">
                  {portalData.documents.map((doc) => (
                    <div
                      key={doc.id}
                      className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                    >
                      <div className="min-w-0">
                        <p className="text-base font-medium text-[#1C1E1C] break-words">
                          {doc.filename}
                        </p>
                        <p className="text-sm text-[#444A43] mt-0.5">
                          {formatBytes(doc.size_bytes)} · {formatDateTime(doc.created_at)}
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={downloadingId === doc.id}
                        onClick={() => handlePortalDownload(doc)}
                        className="w-full sm:w-auto min-h-[42px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-4 py-2 text-sm font-medium shrink-0 transition-colors cursor-pointer"
                      >
                        {downloadingId === doc.id ? "Descargando..." : "Descargar"}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}
      </main>

      <footer className="py-5 text-center text-xs text-[#6B716A]">
        Acceso seguro de solo lectura · Cifrado AES-256-GCM · Trazabilidad auditada
      </footer>
    </div>
  );
}

export default function App() {
  const [portalToken, setPortalToken] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return (params.get("portal") || "").trim();
  });

  if (portalToken) {
    return (
      <ClientPortalView
        portalToken={portalToken}
        onExit={() => {
          window.history.replaceState({}, document.title, window.location.pathname);
          setPortalToken("");
        }}
      />
    );
  }

  return <LacreWorkspace />;
}

function LacreWorkspace() {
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
  const [showAuthPassword, setShowAuthPassword] = useState(false);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authNotice, setAuthNotice] = useState("");

  // Navegación, responsive y mensajes del dashboard
  const [activeTab, setActiveTab] = useState("cases");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [showNewCaseFormMobile, setShowNewCaseFormMobile] = useState(false);
  const [showNewDeadlineFormMobile, setShowNewDeadlineFormMobile] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  // Mi cuenta y perfil 
  const [accountInfo, setAccountInfo] = useState(null);
  const [profileName, setProfileName] = useState("");
  const [profileAvatar, setProfileAvatar] = useState("");
  const [profileDni, setProfileDni] = useState("");
  const [profileSaving, setProfileSaving] = useState(false);
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmNewPw, setConfirmNewPw] = useState("");
  const [pwSaving, setPwSaving] = useState(false);

  // Equipo, invitaciones y dominios autorizados
  const [teamMembers, setTeamMembers] = useState([]);
  const [invitations, setInvitations] = useState([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("lawyer");
  const [inviting, setInviting] = useState(false);
  const [allowedDomains, setAllowedDomains] = useState([]);
  const [newDomain, setNewDomain] = useState("");
  const [domainBusy, setDomainBusy] = useState(false);

  // Expedientes, documentos, visibilidad y permisos
  const [cases, setCases] = useState([]);
  const [caseSearch, setCaseSearch] = useState("");
  const [selectedCase, setSelectedCase] = useState(null);
  const [documents, setDocuments] = useState([]);
  const [casePermissions, setCasePermissions] = useState([]);
  const [newCaseTitle, setNewCaseTitle] = useState("");
  const [newCaseRef, setNewCaseRef] = useState("");
  const [newCaseStatusNote, setNewCaseStatusNote] = useState("En trámite");
  const [uploading, setUploading] = useState(false);
  const [isDraggingFile, setIsDraggingFile] = useState(false);
  const [replacingDocId, setReplacingDocId] = useState("");
  const [togglingVisibilityId, setTogglingVisibilityId] = useState("");

  // Portal de cliente y Magic Links (Item 16)
  const [caseStatusDraft, setCaseStatusDraft] = useState("");
  const [caseStatusSaving, setCaseStatusSaving] = useState(false);
  const [caseMagicLinks, setCaseMagicLinks] = useState([]);
  const [magicLinksLoading, setMagicLinksLoading] = useState(false);
  const [mlClientName, setMlClientName] = useState("");
  const [mlClientDni, setMlClientDni] = useState("");
  const [mlHours, setMlHours] = useState(72);
  const [mlSendEmail, setMlSendEmail] = useState("");
  const [mlSaving, setMlSaving] = useState(false);
  const [latestMagicLink, setLatestMagicLink] = useState(null);
  const [copiedPortalUrl, setCopiedPortalUrl] = useState(false);

  // Plantillas cifradas y renderizador determinista (Item 18)
  const [templates, setTemplates] = useState([]);
  const [templatesLoading, setTemplatesLoading] = useState(false);
  const [templateSearch, setTemplateSearch] = useState("");
  const [selectedTemplate, setSelectedTemplate] = useState(null);
  const [templateDetailLoading, setTemplateDetailLoading] = useState(false);
  const [tplEditorMode, setTplEditorMode] = useState("view"); // "view" | "create" | "edit"
  const [tplTitle, setTplTitle] = useState("");
  const [tplCategory, setTplCategory] = useState("General");
  const [tplContent, setTplContent] = useState("");
  const [tplSaving, setTplSaving] = useState(false);
  const [renderCaseId, setRenderCaseId] = useState("");
  const [renderVars, setRenderVars] = useState({});
  const [renderSaveToCase, setRenderSaveToCase] = useState(false);
  const [renderOutputFormat, setRenderOutputFormat] = useState("docx");
  const [renderFilename, setRenderFilename] = useState("");
  const [renderBusy, setRenderBusy] = useState(false);
  const [renderOutput, setRenderOutput] = useState(null);
  const [copiedRenderText, setCopiedRenderText] = useState(false);
  const [tplDocxFile, setTplDocxFile] = useState(null);
  const [tplDocxTitle, setTplDocxTitle] = useState("");
  const [tplDocxCategory, setTplDocxCategory] = useState("General");
  const [tplDocxBusy, setTplDocxBusy] = useState(false);

  // Auditoría SHA-256
  const [auditLogs, setAuditLogs] = useState([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditLogsLoading, setAuditLogsLoading] = useState(false);
  const [auditAction, setAuditAction] = useState("");
  const [auditActorId, setAuditActorId] = useState("");
  const [auditFrom, setAuditFrom] = useState("");
  const [auditTo, setAuditTo] = useState("");
  const [appliedAuditFilters, setAppliedAuditFilters] = useState(EMPTY_AUDIT_FILTERS);
  const [copiedHashId, setCopiedHashId] = useState(null);
  const [copiedDocHashId, setCopiedDocHashId] = useState(null);
  const [auditResult, setAuditResult] = useState(null);
  const [auditLoading, setAuditLoading] = useState(false);

  // Formulario de permiso sobre expediente
  const [permGranteeId, setPermGranteeId] = useState("");
  const [permLevel, setPermLevel] = useState("viewer");
  const [permGrantType, setPermGrantType] = useState("temporary");
  const [permHours, setPermHours] = useState(24);
  const [permSaving, setPermSaving] = useState(false);

  // Modo Emergencia (Break-Glass, solo admin)
  const [adminDirectory, setAdminDirectory] = useState([]);
  const [emergencyCaseId, setEmergencyCaseId] = useState("");
  const [emergencyReason, setEmergencyReason] = useState("");
  const [emergencyLoading, setEmergencyLoading] = useState(false);

  // Plazos procesales
  const [deadlines, setDeadlines] = useState([]);
  const [deadlineFilter, setDeadlineFilter] = useState("all");
  const [dlCaseId, setDlCaseId] = useState("");
  const [dlTitle, setDlTitle] = useState("");
  const [dlDueAt, setDlDueAt] = useState("");
  const [dispatching, setDispatching] = useState(false);

  // Refs para scroll suave en móvil
  const caseDetailRef = useRef(null);
  const emergencyFormRef = useRef(null);

  const clearFeedback = () => {
    setErrorMsg("");
    setSuccessMsg("");
  };

  const navigateToTab = (tabId) => {
    clearFeedback();
    setActiveTab(tabId);
    setMobileMenuOpen(false);
  };

  useEffect(() => {
    if (!mobileMenuOpen) {
      document.body.style.overflow = "";
      return;
    }
    document.body.style.overflow = "hidden";
    const onKeyDown = (e) => {
      if (e.key === "Escape") setMobileMenuOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = "";
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [mobileMenuOpen]);

  const handleLogout = useCallback((reason = "") => {
    localStorage.removeItem("lacre_token");
    localStorage.removeItem("lacre_role");
    localStorage.removeItem("lacre_email");
    setToken("");
    setRole("");
    setUserEmail("");
    setActiveTab("cases");
    setMobileMenuOpen(false);
    setAccountInfo(null);
    setProfileName("");
    setProfileAvatar("");
    setProfileDni("");
    setTeamMembers([]);
    setAllowedDomains([]);
    setNewDomain("");
    setCases([]);
    setCaseSearch("");
    setSelectedCase(null);
    setDocuments([]);
    setCasePermissions([]);
    setCaseMagicLinks([]);
    setLatestMagicLink(null);
    setCaseStatusDraft("");
    setTemplates([]);
    setSelectedTemplate(null);
    setRenderOutput(null);
    setAdminDirectory([]);
    setDeadlines([]);
    setAuditLogs([]);
    setAuditTotal(0);
    setAuditOffset(0);
    setAuditAction("");
    setAuditActorId("");
    setAuditFrom("");
    setAuditTo("");
    setAppliedAuditFilters(EMPTY_AUDIT_FILTERS);
    setAuditResult(null);
    setInvitations([]);
    setErrorMsg("");
    setSuccessMsg("");
    if (reason) setAuthError(reason);
  }, []);

  const authFetch = useCallback(
    async (path, options = {}) => {
      const { autoLogoutOn401 = true, ...fetchOpts } = options;
      const headers = { ...(fetchOpts.headers || {}) };
      if (token) headers.Authorization = `Bearer ${token}`;
      const res = await fetch(`${API_BASE}${path}`, { ...fetchOpts, headers });
      if (res.status === 401 && autoLogoutOn401) {
        handleLogout("Tu sesión expiró. Ingresá nuevamente para continuar.");
        throw new Error("Sesión expirada");
      }
      return res;
    },
    [token, handleLogout]
  );

  // --- Cargas de datos ---
  const loadAccount = useCallback(async () => {
    try {
      const res = await authFetch("/account/me");
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo cargar la cuenta");
      setAccountInfo(data);
      setProfileName(data.full_name || "");
      setProfileAvatar(data.avatar_data || "");
      setProfileDni(data.dni || "");
      if (data.email) {
        setUserEmail(data.email);
        localStorage.setItem("lacre_email", data.email);
      }
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch]);

  const loadTeamMembers = useCallback(async () => {
    try {
      const res = await authFetch("/team/members");
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo cargar el equipo");
      setTeamMembers(data.members || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch]);

  const loadCases = useCallback(async () => {
    try {
      const res = await authFetch("/cases");
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar los expedientes");
      const list = data.cases || [];
      setCases(list);
      setSelectedCase((prev) => {
        if (!prev && list.length > 0) return list[0];
        if (prev) return list.find((c) => c.id === prev.id) || list[0] || null;
        return null;
      });
      const writable = list.filter((c) => c.access_level !== "viewer");
      setDlCaseId((prev) => (writable.some((c) => c.id === prev) ? prev : writable[0]?.id ?? ""));
      setRenderCaseId((prev) => (list.some((c) => c.id === prev) ? prev : list[0]?.id ?? ""));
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
        const data = await parseJsonSafe(res);
        if (!res.ok) throw new Error(data.error || "No se pudieron cargar los documentos");
        setDocuments(data.documents || []);
      } catch (err) {
        if (err.message !== "Sesión expirada") setErrorMsg(err.message);
      }
    },
    [authFetch]
  );

  const loadCasePermissions = useCallback(
    async (caseId, accessLevel) => {
      if (!caseId || accessLevel !== "owner") {
        setCasePermissions([]);
        return;
      }
      try {
        const res = await authFetch(`/cases/${caseId}/permissions`);
        const data = await parseJsonSafe(res);
        if (!res.ok) throw new Error(data.error || "No se pudieron cargar los permisos");
        setCasePermissions(data.permissions || []);
      } catch (err) {
        if (err.message !== "Sesión expirada") setErrorMsg(err.message);
      }
    },
    [authFetch]
  );

  const loadCaseMagicLinks = useCallback(
    async (caseId) => {
      if (!caseId) {
        setCaseMagicLinks([]);
        return;
      }
      setMagicLinksLoading(true);
      try {
        const res = await authFetch(`/cases/${caseId}/magic-links`);
        const data = await parseJsonSafe(res);
        if (!res.ok) throw new Error(data.error || "No se pudieron cargar los enlaces de cliente");
        setCaseMagicLinks(data.magic_links || []);
      } catch (err) {
        if (err.message !== "Sesión expirada") setErrorMsg(err.message);
      } finally {
        setMagicLinksLoading(false);
      }
    },
    [authFetch]
  );

  const loadTemplates = useCallback(async () => {
    setTemplatesLoading(true);
    try {
      const res = await authFetch("/templates");
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar las plantillas");
      setTemplates(data.templates || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setTemplatesLoading(false);
    }
  }, [authFetch]);

  const loadTemplateDetail = useCallback(
    async (tplId) => {
      if (!tplId) {
        setSelectedTemplate(null);
        return;
      }
      setTemplateDetailLoading(true);
      try {
        const res = await authFetch(`/templates/${tplId}`);
        const data = await parseJsonSafe(res);
        if (!res.ok) throw new Error(data.error || "No se pudo abrir la plantilla");
        setSelectedTemplate(data);
        setRenderFilename(`${(data.title || "escrito").trim()}.txt`);
        setRenderOutput(null);
        setRenderVars((prev) => {
          const next = {};
          for (const v of data.variables || []) {
            next[v] = prev[v] || "";
          }
          return next;
        });
      } catch (err) {
        if (err.message !== "Sesión expirada") setErrorMsg(err.message);
      } finally {
        setTemplateDetailLoading(false);
      }
    },
    [authFetch]
  );

  const loadDeadlines = useCallback(async () => {
    try {
      const res = await authFetch("/deadlines");
      const data = await parseJsonSafe(res);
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
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar las invitaciones");
      setInvitations(data.invitations || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch, role]);

  const loadAllowedDomains = useCallback(async () => {
    if (role !== "admin") return;
    try {
      const res = await authFetch("/admin/allowed-domains");
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudieron cargar los dominios autorizados");
      setAllowedDomains(data.domains || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch, role]);

  const loadAdminDirectory = useCallback(async () => {
    if (role !== "admin") return;
    try {
      const res = await authFetch("/admin/cases/directory");
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo cargar el directorio de emergencia");
      setAdminDirectory(data.cases || []);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  }, [authFetch, role]);

  const loadAuditLogs = useCallback(
    async (nextOffset = 0, filters = appliedAuditFilters) => {
      if (role !== "admin") return;
      setAuditLogsLoading(true);
      try {
        const params = new URLSearchParams({
          limit: String(AUDIT_PAGE_SIZE),
          offset: String(nextOffset),
        });
        if (filters.action) params.set("action", filters.action);
        if (filters.actor_id) params.set("actor_id", filters.actor_id);
        if (filters.from) params.set("from", filters.from);
        if (filters.to) params.set("to", filters.to);

        const res = await authFetch(`/audit/logs?${params.toString()}`);
        const data = await parseJsonSafe(res);
        if (!res.ok) throw new Error(data.error || "No se pudo cargar el historial de auditoría");

        setAuditLogs(data.logs || []);
        setAuditTotal(data.total || 0);
        setAuditOffset(data.offset || 0);
      } catch (err) {
        if (err.message !== "Sesión expirada") setErrorMsg(err.message);
      } finally {
        setAuditLogsLoading(false);
      }
    },
    [authFetch, role, appliedAuditFilters]
  );

  useEffect(() => {
    if (!token) return;
    loadAccount();
    loadTeamMembers();
    loadCases();
    loadDeadlines();
    loadTemplates();
    if (role === "admin") {
      loadInvitations();
      loadAllowedDomains();
      loadAdminDirectory();
    }
  }, [
    token,
    role,
    loadAccount,
    loadTeamMembers,
    loadCases,
    loadDeadlines,
    loadTemplates,
    loadInvitations,
    loadAllowedDomains,
    loadAdminDirectory,
  ]);

  const selectedCaseId = selectedCase?.id || "";
  const selectedCaseAccess = selectedCase?.access_level || "";

  useEffect(() => {
    if (token && selectedCaseId) {
      loadDocuments(selectedCaseId);
      loadCasePermissions(selectedCaseId, selectedCaseAccess);
      loadCaseMagicLinks(selectedCaseId);
      setLatestMagicLink(null);
    } else {
      setDocuments([]);
      setCasePermissions([]);
      setCaseMagicLinks([]);
      setLatestMagicLink(null);
    }
  }, [token, selectedCaseId, selectedCaseAccess, loadDocuments, loadCasePermissions, loadCaseMagicLinks]);

  useEffect(() => {
    setCaseStatusDraft(selectedCase?.client_status_note || "En trámite");
  }, [selectedCase?.id, selectedCase?.client_status_note]);

  useEffect(() => {
    if (token && role === "admin" && activeTab === "audit") {
      loadAuditLogs(0, appliedAuditFilters);
    }
  }, [token, role, activeTab, appliedAuditFilters, loadAuditLogs]);

  // --- Derivados y filtros en memoria ---
  const filteredCases = useMemo(() => {
    const q = caseSearch.trim().toLowerCase();
    if (!q) return cases;
    return cases.filter((c) => {
      const haystack = [c.title, c.reference_code, c.owner_name, c.owner_email]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [cases, caseSearch]);

  const filteredTemplates = useMemo(() => {
    const q = templateSearch.trim().toLowerCase();
    if (!q) return templates;
    return templates.filter((t) => {
      const haystack = [t.title, t.category, t.created_by_name, t.created_by_email]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [templates, templateSearch]);

  const urgentDeadlinesCount = useMemo(() => {
    const cutoff = Date.now() + 48 * 60 * 60 * 1000;
    return deadlines.filter((dl) => {
      if (dl.status === "completed") return false;
      const due = new Date(dl.due_at).getTime();
      return !Number.isNaN(due) && due <= cutoff;
    }).length;
  }, [deadlines]);

  const filteredDeadlines = useMemo(() => {
    const now = Date.now();
    return deadlines.filter((dl) => {
      const isCompleted = dl.status === "completed";
      const isOverdue = !isCompleted && new Date(dl.due_at).getTime() < now;
      if (deadlineFilter === "pending") return !isCompleted && !isOverdue;
      if (deadlineFilter === "overdue") return isOverdue;
      if (deadlineFilter === "completed") return isCompleted;
      return true;
    });
  }, [deadlines, deadlineFilter]);

  // === FIN PASADA 1 (pegar Pasada 2 justo debajo de esta linea) ===
const otherMembers = teamMembers.filter((m) => !m.is_self);
  const writableCases = cases.filter((c) => c.access_level !== "viewer");
  const canUploadSelected =
    Boolean(selectedCase) &&
    selectedCase.access_level !== "viewer" &&
    selectedCase.access_level !== "none";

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
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "Credenciales inválidas");

      localStorage.setItem("lacre_token", data.token);
      localStorage.setItem("lacre_role", data.role || "lawyer");
      localStorage.setItem("lacre_email", email.trim());
      setToken(data.token);
      setRole(data.role || "lawyer");
      setUserEmail(email.trim());
      setPassword("");
      setShowAuthPassword(false);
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
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo activar la invitación");

      window.history.replaceState({}, document.title, window.location.pathname);
      setInviteToken("");
      setEmail(data.email || "");
      setPassword("");
      setConfirmPassword("");
      setShowAuthPassword(false);
      setAuthNotice(`Cuenta activada para ${data.email}. Ya podés ingresar con tu contraseña.`);
    } catch (err) {
      setAuthError(err.message);
    } finally {
      setAuthLoading(false);
    }
  };

  // --- Handlers de cuenta y perfil (con DNI para marca de agua) ---
  const handleAvatarSelect = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    clearFeedback();
    if (!file.type.startsWith("image/")) {
      setErrorMsg("Seleccioná una imagen en formato JPG, PNG o WebP.");
      return;
    }
    try {
      const dataUrl = await compressImageToDataUrl(file, 256);
      setProfileAvatar(dataUrl);
    } catch (err) {
      setErrorMsg(err.message);
    }
  };

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    clearFeedback();
    const cleanDni = sanitizeDniInput(profileDni);
    if (!isValidOptionalDni(cleanDni)) {
      setErrorMsg("El DNI debe contener entre 7 y 8 números (o dejarse vacío).");
      return;
    }
    setProfileSaving(true);
    try {
      const res = await authFetch("/account/profile", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          full_name: profileName.trim(),
          avatar_data: profileAvatar,
          dni: cleanDni,
        }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo actualizar el perfil");

      setAccountInfo((prev) =>
        prev
          ? {
              ...prev,
              full_name: data.full_name || "",
              avatar_data: data.avatar_data || "",
              dni: data.dni || "",
            }
          : prev
      );
      setProfileName(data.full_name || "");
      setProfileAvatar(data.avatar_data || "");
      setProfileDni(data.dni || "");
      setSuccessMsg("Perfil actualizado correctamente y registrado en auditoría.");
      await Promise.all([loadTeamMembers(), loadCases()]);
      if (selectedCase?.id) await loadDocuments(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setProfileSaving(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    clearFeedback();
    if (newPw.length < 10) {
      setErrorMsg("La nueva contraseña debe tener al menos 10 caracteres.");
      return;
    }
    if (newPw !== confirmNewPw) {
      setErrorMsg("La confirmación de la nueva contraseña no coincide.");
      return;
    }

    setPwSaving(true);
    try {
      // autoLogoutOn401: false evita cerrar sesión si se ingresó mal la contraseña actual
      const res = await authFetch("/account/password", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ current_password: currentPw, new_password: newPw }),
        autoLogoutOn401: false,
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) {
        if (res.status === 401 && /token|bearer|expirad/i.test(data.error || "")) {
          handleLogout("Tu sesión expiró. Ingresá nuevamente para continuar.");
          return;
        }
        throw new Error(data.error || "No se pudo actualizar la contraseña");
      }
      setCurrentPw("");
      setNewPw("");
      setConfirmNewPw("");
      setSuccessMsg("Contraseña actualizada y registrada en auditoría SHA-256.");
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setPwSaving(false);
    }
  };

  // --- Handlers de expedientes, estado de cliente y permisos ---
  const handleSelectCase = (caseObj) => {
    setSelectedCase(caseObj);
    if (window.innerWidth < 1024 && caseDetailRef.current) {
      setTimeout(() => {
        caseDetailRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 60);
    }
  };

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
          client_status_note: newCaseStatusNote.trim() || "En trámite",
        }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "Error al crear expediente");
      setNewCaseTitle("");
      setNewCaseRef("");
      setNewCaseStatusNote("En trámite");
      setShowNewCaseFormMobile(false);
      setSuccessMsg(`Expediente "${data.title}" creado bajo tu titularidad exclusiva.`);
      await loadCases();
      if (role === "admin") await loadAdminDirectory();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleSaveCaseClientStatus = async (e) => {
    e.preventDefault();
    if (!selectedCase) return;
    clearFeedback();
    const note = caseStatusDraft.trim();
    if (!note || note.length > 500) {
      setErrorMsg("El estado para el cliente debe tener entre 1 y 500 caracteres.");
      return;
    }
    setCaseStatusSaving(true);
    try {
      const res = await authFetch(`/cases/${selectedCase.id}/client-status`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_status_note: note }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo actualizar el estado visible");

      setCases((prev) =>
        prev.map((c) =>
          c.id === selectedCase.id ? { ...c, client_status_note: data.client_status_note } : c
        )
      );
      setSelectedCase((prev) =>
        prev ? { ...prev, client_status_note: data.client_status_note } : prev
      );
      setSuccessMsg("Estado visible para el cliente actualizado y registrado en auditoría.");
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setCaseStatusSaving(false);
    }
  };

  const handleCloseCase = async (caseObj) => {
    if (
      !window.confirm(
        `¿Cerrar el expediente "${caseObj.title}"? Todos los permisos "hasta el cierre" caducarán automáticamente.`
      )
    ) {
      return;
    }
    clearFeedback();
    try {
      const res = await authFetch(`/cases/${caseObj.id}/close`, { method: "PATCH" });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo cerrar el expediente");
      setSuccessMsg(`Expediente "${caseObj.title}" cerrado.`);
      await loadCases();
      if (role === "admin") await loadAdminDirectory();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleGrantPermission = async (e) => {
    e.preventDefault();
    if (!selectedCase || !permGranteeId) return;
    clearFeedback();
    setPermSaving(true);
    try {
      const payload = {
        grantee_id: permGranteeId,
        access_level: permLevel,
        grant_type: permGrantType,
      };
      if (permGrantType === "temporary") {
        payload.hours = Number(permHours) || 24;
      }

      const res = await authFetch(`/cases/${selectedCase.id}/permissions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo otorgar el permiso");

      setPermGranteeId("");
      setSuccessMsg(
        `Permiso de ${permLevel === "editor" ? "Editor" : "Observador"} otorgado a ${data.grantee_email}.`
      );
      await loadCasePermissions(selectedCase.id, selectedCase.access_level);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setPermSaving(false);
    }
  };

  const handleRevokePermission = async (permId) => {
    if (!selectedCase) return;
    clearFeedback();
    try {
      const res = await authFetch(`/cases/${selectedCase.id}/permissions/${permId}`, {
        method: "DELETE",
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo revocar el permiso");
      setSuccessMsg("Permiso revocado inmediatamente.");
      await loadCasePermissions(selectedCase.id, selectedCase.access_level);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  // --- Handlers de documentos cifrados ---
  const uploadFileToSelectedCase = async (file) => {
    if (!file || !selectedCase) return;
    clearFeedback();
    if (file.size === 0) {
      setErrorMsg("El archivo seleccionado está vacío.");
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setErrorMsg(`El archivo supera el límite máximo permitido (${formatBytes(MAX_UPLOAD_BYTES)}).`);
      return;
    }
    setUploading(true);
    try {
      const res = await authFetch(`/cases/${selectedCase.id}/documents`, {
        method: "POST",
        headers: {
          "X-Filename": safeHeaderFilename(file.name),
          "Content-Type": file.type || "application/octet-stream",
        },
        body: file,
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "Error al cifrar y subir documento");
      setSuccessMsg(`"${data.filename || file.name}" cifrado con AES-256-GCM y guardado en la bóveda.`);
      await loadDocuments(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setUploading(false);
    }
  };

  const handleUploadDocument = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    await uploadFileToSelectedCase(file);
  };

  const handleDropDocument = async (e) => {
    e.preventDefault();
    setIsDraggingFile(false);
    if (!canUploadSelected || uploading) return;
    const file = e.dataTransfer.files?.[0];
    await uploadFileToSelectedCase(file);
  };

  const handleReplaceDocument = async (doc, e) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    clearFeedback();
    if (file.size === 0) {
      setErrorMsg("El archivo seleccionado está vacío.");
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setErrorMsg(`El archivo supera el límite máximo permitido (${formatBytes(MAX_UPLOAD_BYTES)}).`);
      return;
    }
    setReplacingDocId(doc.id);
    try {
      const res = await authFetch(`/documents/${doc.id}`, {
        method: "PUT",
        headers: {
          "X-Filename": safeHeaderFilename(file.name),
          "Content-Type": file.type || "application/octet-stream",
        },
        body: file,
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo reemplazar el documento");
      setSuccessMsg(`Documento actualizado a "${data.filename || file.name}" y registrado en auditoría.`);
      await loadDocuments(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setReplacingDocId("");
    }
  };

  const handleToggleDocVisibility = async (doc) => {
    clearFeedback();
    const nextVisible = !doc.client_visible;
    setTogglingVisibilityId(doc.id);
    try {
      const res = await authFetch(`/documents/${doc.id}/visibility`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_visible: nextVisible }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo cambiar la visibilidad");

      setDocuments((prev) =>
        prev.map((d) => (d.id === doc.id ? { ...d, client_visible: data.client_visible } : d))
      );
      setSuccessMsg(
        data.client_visible
          ? `"${doc.filename}" ahora es visible en el Portal de Cliente.`
          : `"${doc.filename}" volvió a ser interno del estudio.`
      );
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setTogglingVisibilityId("");
    }
  };

  const handleDeleteDocument = async (doc) => {
    const docName = doc.filename || doc.original_name || "este documento";
    if (!window.confirm(`¿Eliminar "${docName}" de la bóveda? Quedará constancia en auditoría.`)) {
      return;
    }
    clearFeedback();
    try {
      const res = await authFetch(`/documents/${doc.id}`, { method: "DELETE" });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo eliminar el documento");
      setSuccessMsg(`"${docName}" eliminado y sellado en auditoría.`);
      await loadDocuments(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleDownloadDocument = async (doc) => {
    clearFeedback();
    try {
      const res = await authFetch(`/documents/${doc.id}`);
      if (!res.ok) {
        const data = await parseJsonSafe(res);
        throw new Error(data.error || "No se pudo descargar el documento");
      }
      const watermarked = res.headers.get("X-Document-Watermarked") === "true";
      const downloadName = extractFilenameFromDisposition(
        res.headers.get("Content-Disposition"),
        doc.filename || doc.original_name || "documento"
      );
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = downloadName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);

      if (watermarked) {
        setSuccessMsg(
          accountInfo?.dni
            ? `"${downloadName}" descargado con marca de agua diagonal (DNI ${accountInfo.dni}).`
            : `"${downloadName}" descargado con marca de agua. Tip: cargá tu DNI en Mi cuenta para incluirlo en el sello.`
        );
      }
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  // --- Handlers de Portal de Cliente / Magic Links (Item 16) ---
  const handleCreateMagicLink = async (e) => {
    e.preventDefault();
    if (!selectedCase) return;
    clearFeedback();
    const cleanName = mlClientName.trim() || "Cliente";
    const cleanDni = sanitizeDniInput(mlClientDni);
    if (!isValidOptionalDni(cleanDni)) {
      setErrorMsg("El DNI del cliente debe tener entre 7 y 8 números (o dejarse vacío).");
      return;
    }

    setMlSaving(true);
    try {
      const payload = {
        client_name: cleanName,
        client_dni: cleanDni,
        hours: Math.min(720, Math.max(1, Number(mlHours) || 72)),
      };
      if (mlSendEmail.trim()) {
        payload.send_to_email = mlSendEmail.trim();
      }
      if (caseStatusDraft.trim()) {
        payload.client_status_note = caseStatusDraft.trim();
      }

      const res = await authFetch(`/cases/${selectedCase.id}/magic-links`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo generar el enlace del portal");

      const localPortalUrl = `${window.location.origin}${window.location.pathname}?portal=${data.token}`;
      setLatestMagicLink({ ...data, local_url: localPortalUrl });
      setCopiedPortalUrl(false);
      setMlClientName("");
      setMlClientDni("");
      setMlSendEmail("");
      setSuccessMsg(
        payload.send_to_email
          ? `Enlace de solo lectura generado y enviado por correo a ${payload.send_to_email}.`
          : "Enlace de solo lectura generado. Copialo ahora porque el token no se vuelve a mostrar."
      );
      await loadCaseMagicLinks(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setMlSaving(false);
    }
  };

  const handleRevokeMagicLink = async (linkId) => {
    if (!selectedCase) return;
    clearFeedback();
    try {
      const res = await authFetch(`/cases/${selectedCase.id}/magic-links/${linkId}`, {
        method: "DELETE",
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo revocar el enlace");
      if (latestMagicLink?.id === linkId) setLatestMagicLink(null);
      setSuccessMsg("Enlace de cliente revocado inmediatamente.");
      await loadCaseMagicLinks(selectedCase.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleCopyPortalUrl = async (url) => {
    const ok = await copyTextToClipboard(url);
    if (!ok) {
      setErrorMsg("No se pudo copiar el enlace al portapapeles.");
      return;
    }
    setCopiedPortalUrl(true);
    setTimeout(() => setCopiedPortalUrl(false), 2000);
  };

  // --- Handlers de Plantillas cifradas ---
  const handleSelectTemplate = async (tplSummary) => {
    clearFeedback();
    setTplEditorMode("view");
    await loadTemplateDetail(tplSummary.id);
  };

  const handleStartCreateTemplate = () => {
    clearFeedback();
    setTplEditorMode("create");
    setTplTitle("");
    setTplCategory("Escritos judiciales");
    setTplContent(
      "PROMUEVE DEMANDA / PRESENTA ESCRITO\n\n" +
        "Expediente: {{caratula}} ({{referencia}})\n" +
        "Estudio: {{estudio}}\n" +
        "Fecha: {{fecha}}\n\n" +
        "Sr. Juez:\n\n" +
        "{{abogado}} (DNI {{abogado_dni}}), en representación de {{cliente}} (DNI {{dni}}), a V.S. respetuosamente dice:\n\n" +
        "I. OBJETO\n...\n"
    );
    setRenderOutput(null);
  };

  const handleStartEditTemplate = () => {
    if (!selectedTemplate) return;
    clearFeedback();
    setTplTitle(selectedTemplate.title || "");
    setTplCategory(selectedTemplate.category || "General");
    setTplContent(selectedTemplate.content || "");
    setTplEditorMode("edit");
  };

  const handleSaveTemplate = async (e) => {
    e.preventDefault();
    clearFeedback();
    if (!tplTitle.trim() || !tplContent.trim()) {
      setErrorMsg("Completá título y contenido de la plantilla.");
      return;
    }
    setTplSaving(true);
    try {
      const isEdit = tplEditorMode === "edit" && selectedTemplate?.id;
      const url = isEdit ? `/templates/${selectedTemplate.id}` : "/templates";
      const method = isEdit ? "PUT" : "POST";
      const res = await authFetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: tplTitle.trim(),
          category: tplCategory.trim() || "General",
          content: tplContent,
        }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo guardar la plantilla");

      setSuccessMsg(
        isEdit
          ? `Plantilla "${data.title}" actualizada y re-cifrada con AES-256-GCM.`
          : `Plantilla "${data.title}" cifrada y guardada en la bóveda.`
      );
      setTplEditorMode("view");
      await loadTemplates();
      await loadTemplateDetail(data.id);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setTplSaving(false);
    }
  };

  const handleDeleteTemplate = async (tpl) => {
    if (!window.confirm(`¿Eliminar la plantilla "${tpl.title}"? Quedará asentado en auditoría.`)) {
      return;
    }
    clearFeedback();
    try {
      const res = await authFetch(`/templates/${tpl.id}`, { method: "DELETE" });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo eliminar la plantilla");
      setSuccessMsg(`Plantilla "${tpl.title}" eliminada.`);
      if (selectedTemplate?.id === tpl.id) {
        setSelectedTemplate(null);
        setRenderOutput(null);
        setTplEditorMode("view");
      }
      await loadTemplates();
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  const handleUploadDocxTemplate = async (e) => {
    e.preventDefault();
    clearFeedback();
    if (!tplDocxFile) {
      setErrorMsg("Seleccioná un archivo .docx para subir.");
      return;
    }
    if (!tplDocxFile.name.toLowerCase().endsWith(".docx")) {
      setErrorMsg("Solo se admiten archivos Word en formato .docx.");
      return;
    }
    const title = (tplDocxTitle.trim() || tplDocxFile.name.replace(/\.docx$/i, "")).slice(0, 160);
    const category = (tplDocxCategory.trim() || "General").slice(0, 60);

    setTplDocxBusy(true);
    try {
      const qs = new URLSearchParams({ title, category }).toString();
      const res = await authFetch(`/templates/docx?${qs}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          "X-Filename": tplDocxFile.name,
        },
        body: tplDocxFile,
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo subir la plantilla Word");

      setTplDocxFile(null);
      setTplDocxTitle("");
      setTplDocxCategory("General");
      setSuccessMsg(
        `Plantilla Word guardada cifrada (${data.variables?.length || 0} campos detectados).`
      );
      await loadTemplates();
      if (data.id) {
        await handleSelectTemplate(data);
      }
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setTplDocxBusy(false);
    }
  };
  
  const handleRenderTemplate = async (e) => {
    e.preventDefault();
    if (!selectedTemplate?.id) return;
    clearFeedback();
    if (renderSaveToCase && !renderCaseId) {
      setErrorMsg("Seleccioná un expediente para guardar el escrito en la bóveda.");
      return;
    }

    const cleanedVars = {};
    for (const [k, rawVal] of Object.entries(renderVars)) {
      const trimmed = String(rawVal || "").trim();
      if (!trimmed) continue;

      const meta = getTemplateVarMeta(k);
      if (meta.kind === "dni") {
        const clean = sanitizeDniInput(trimmed);
        if (!isValidOptionalDni(clean)) {
          setErrorMsg(`"${meta.label}" debe contener entre 7 y 8 números.`);
          return;
        }
        cleanedVars[k] = clean;
      } else if (meta.kind === "cuit") {
        const clean = sanitizeCuitInput(trimmed);
        if (clean.length !== 11) {
          setErrorMsg(`"${meta.label}" debe contener exactamente 11 números.`);
          return;
        }
        cleanedVars[k] = clean;
      } else if (meta.kind === "date") {
        cleanedVars[k] = formatIsoDateToDmy(trimmed);
      } else if (meta.kind === "email") {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
          setErrorMsg(`"${meta.label}" no tiene un formato de correo válido.`);
          return;
        }
        cleanedVars[k] = trimmed;
      } else {
        cleanedVars[k] = trimmed;
      }
    }

    const missingLabels = (selectedTemplate.variables || [])
      .filter((v) => {
        if (cleanedVars[v]) return false;
        if (PROFILE_AUTO_VARS.has(v)) return false;
        if (CASE_AUTO_VARS.has(v) && renderCaseId) return false;
        return true;
      })
      .map((v) => getTemplateVarMeta(v).label);

    if (missingLabels.length > 0) {
      const proceed = window.confirm(
        `Quedan campos sin completar (${missingLabels.join(", ")}).\n\nSi continuás, aparecerán como {{ variable }} en el escrito generado. ¿Querés generarlo igual?`
      );
      if (!proceed) return;
    }

    setRenderBusy(true);
    try {
      const payload = {
        case_id: renderCaseId || "",
        variables: cleanedVars,
        save_to_case: renderSaveToCase,
      };
      if (selectedTemplate.format === "docx") {
        payload.output_format = renderOutputFormat;
      }
      if (renderSaveToCase && renderFilename.trim()) {
        payload.filename = renderFilename.trim();
      }

      const res = await authFetch(`/templates/${selectedTemplate.id}/render`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

const tplFmtHeader = res.headers.get("X-Template-Format") || "";
      const contentType = res.headers.get("Content-Type") || "";
      const isBinaryResp =
        tplFmtHeader === "docx" ||
        tplFmtHeader === "pdf" ||
        contentType.includes("wordprocessingml") ||
        contentType.includes("application/pdf");

      if (!res.ok) {
        const errData = await parseJsonSafe(res);
        throw new Error(errData.error || "No se pudo generar el escrito");
      }

      if (isBinaryResp) {
        const isPdf = tplFmtHeader === "pdf" || contentType.includes("application/pdf");
        const ext = isPdf ? ".pdf" : ".docx";
        const blob = await res.blob();
        const fallbackName = `${(renderFilename.trim() || selectedTemplate.title || "escrito").replace(/\.(docx|pdf)$/i, "")}${ext}`;
        const filename = extractDownloadFilename(res.headers.get("Content-Disposition"), fallbackName);

        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);

        const savedDocId = res.headers.get("X-Saved-Document-Id") || "";
        const watermarked = res.headers.get("X-Document-Watermarked") === "true";
        const unresolvedRaw = res.headers.get("X-Unresolved-Variables") || "";
        const unresolvedVars = unresolvedRaw
          ? unresolvedRaw.split(",").map((s) => s.trim()).filter(Boolean)
          : [];

        setRenderOutput({
          format: isPdf ? "pdf" : "docx",
          title: selectedTemplate.title,
          filename,
          watermarked,
          saved_document_id: savedDocId || undefined,
          unresolved_variables: unresolvedVars,
        });

        const labelDoc = isPdf
          ? watermarked
            ? "PDF con marca de agua"
            : "Documento PDF"
          : "Documento Word (.docx)";

        if (savedDocId) {
          setSuccessMsg(`${labelDoc} generado, descargado y guardado cifrado en el expediente.`);
          if (selectedCase?.id === renderCaseId) {
            await loadDocuments(renderCaseId);
          }
        } else {
          setSuccessMsg(`${labelDoc} generado y descargado.`);
        }
      } else {
        const data = await parseJsonSafe(res);
        setRenderOutput({ ...data, format: "text" });
        if (data.saved_document_id) {
          setSuccessMsg("Escrito generado y guardado cifrado en el expediente seleccionado.");
          if (selectedCase?.id === renderCaseId) {
            await loadDocuments(renderCaseId);
          }
        } else {
          setSuccessMsg("Escrito generado de forma determinista.");
        }
      }
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setRenderBusy(false);
    }
  };

  const handleCopyRenderedText = async () => {
    if (!renderOutput?.rendered_text) return;
    const ok = await copyTextToClipboard(renderOutput.rendered_text);
    if (!ok) {
      setErrorMsg("No se pudo copiar el texto al portapapeles.");
      return;
    }
    setCopiedRenderText(true);
    setTimeout(() => setCopiedRenderText(false), 1800);
  };

  const handleDownloadRenderedText = () => {
    if (!renderOutput?.rendered_text) return;
    const blob = new Blob([renderOutput.rendered_text], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = (renderFilename.trim() || `${renderOutput.title || "escrito"}.txt`).replace(
      /[\\/:*?"<>|]/g,
      "_"
    );
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  // --- Handlers de Break-Glass (Modo Emergencia) ---
  const handleStartEmergency = (caseId) => {
    setEmergencyCaseId(caseId);
    setEmergencyReason("");
    setTimeout(() => {
      emergencyFormRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 50);
  };

  const handleActivateEmergency = async (e) => {
    e.preventDefault();
    if (!emergencyCaseId) return;
    clearFeedback();
    if (emergencyReason.trim().length < 10) {
      setErrorMsg("El motivo de emergencia debe tener al menos 10 caracteres.");
      return;
    }
    setEmergencyLoading(true);
    try {
      const res = await authFetch(`/cases/${emergencyCaseId}/emergency-access`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason: emergencyReason.trim(), hours: 24 }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo activar el Modo Emergencia");

      setEmergencyCaseId("");
      setEmergencyReason("");
      setSuccessMsg(
        `Modo Emergencia activado por 24 horas. Se notificó automáticamente por correo a ${data.notified_owner}.`
      );
      await Promise.all([loadAdminDirectory(), loadCases(), loadDeadlines()]);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setEmergencyLoading(false);
    }
  };

  const handleEndEmergency = async (caseId) => {
    clearFeedback();
    try {
      const res = await authFetch(`/cases/${caseId}/emergency-access/end`, { method: "POST" });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo finalizar el Modo Emergencia");
      setSuccessMsg("Acceso de emergencia finalizado y registrado en auditoría.");
      await Promise.all([loadAdminDirectory(), loadCases(), loadDeadlines()]);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    }
  };

  // --- Handlers de plazos, auditoría e invitaciones ---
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
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "Error al crear plazo");
      setDlTitle("");
      setDlDueAt("");
      setShowNewDeadlineFormMobile(false);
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
      const data = await parseJsonSafe(res);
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
      const data = await parseJsonSafe(res);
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

  const handleCopyHash = async (log) => {
    const ok = await copyTextToClipboard(log.entry_hash || "");
    if (!ok) {
      setErrorMsg("No se pudo copiar el sello digital al portapapeles.");
      return;
    }
    setCopiedHashId(log.id);
    setTimeout(() => {
      setCopiedHashId((prev) => (prev === log.id ? null : prev));
    }, 1800);
  };

  const handleCopyDocHash = async (doc) => {
    const hash = doc.sha256 || doc.sha256_hex || "";
    const ok = await copyTextToClipboard(hash);
    if (!ok) {
      setErrorMsg("No se pudo copiar el sello digital al portapapeles.");
      return;
    }
    setCopiedDocHashId(doc.id);
    setTimeout(() => {
      setCopiedDocHashId((prev) => (prev === doc.id ? null : prev));
    }, 1800);
  };

  const handleVerifyAudit = async () => {
    clearFeedback();
    setAuditLoading(true);
    try {
      const res = await authFetch("/audit/verify");
      const data = await parseJsonSafe(res);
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

  const handleApplyAuditFilters = (e) => {
    e.preventDefault();
    setAppliedAuditFilters({
      action: auditAction,
      actor_id: auditActorId,
      from: auditFrom,
      to: auditTo,
    });
  };

  const handleClearAuditFilters = () => {
    setAuditAction("");
    setAuditActorId("");
    setAuditFrom("");
    setAuditTo("");
    setAppliedAuditFilters(EMPTY_AUDIT_FILTERS);
  };

  const handleAddDomain = async (e) => {
    e.preventDefault();
    clearFeedback();
    const clean = newDomain.trim();
    if (!clean) return;
    setDomainBusy(true);
    try {
      const res = await authFetch("/admin/allowed-domains", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: clean }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo agregar el dominio");
      setAllowedDomains(data.domains || []);
      setNewDomain("");
      setSuccessMsg(`Dominio @${clean.replace(/^@/, "").toLowerCase()} autorizado y registrado en auditoría.`);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setDomainBusy(false);
    }
  };

  const handleRemoveDomain = async (domain) => {
    if (
      !window.confirm(
        `¿Quitar @${domain} de los dominios autorizados? No se podrán emitir nuevas invitaciones a ese dominio.`
      )
    ) {
      return;
    }
    clearFeedback();
    setDomainBusy(true);
    try {
      const res = await authFetch(
        `/admin/allowed-domains?domain=${encodeURIComponent(domain)}`,
        { method: "DELETE" }
      );
      const data = await parseJsonSafe(res);
      if (!res.ok) throw new Error(data.error || "No se pudo quitar el dominio");
      setAllowedDomains(data.domains || []);
      setSuccessMsg(`Dominio @${domain} eliminado y registrado en auditoría.`);
    } catch (err) {
      if (err.message !== "Sesión expirada") setErrorMsg(err.message);
    } finally {
      setDomainBusy(false);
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
      const data = await parseJsonSafe(res);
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
      <div className="relative min-h-screen overflow-hidden bg-[#111513] text-[#F7F6F2] flex items-center justify-center p-4 sm:p-6">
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

        <div className="relative z-10 w-full max-w-md rounded-2xl border border-[#C2A66B]/25 bg-[#161B18]/75 backdrop-blur-xl shadow-2xl p-6 sm:p-10">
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
                <div className="flex items-center justify-between mb-2">
                  <label className="block text-sm font-medium text-[#DDE2DC]">
                    Nueva contraseña (mínimo 10 caracteres)
                  </label>
                  <button
                    type="button"
                    onClick={() => setShowAuthPassword((v) => !v)}
                    className="text-xs text-[#C2A66B] hover:text-[#D8BF87] cursor-pointer"
                  >
                    {showAuthPassword ? "Ocultar" : "Mostrar"}
                  </button>
                </div>
                <input
                  type={showAuthPassword ? "text" : "password"}
                  required
                  minLength={10}
                  autoComplete="new-password"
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
                  type={showAuthPassword ? "text" : "password"}
                  required
                  minLength={10}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <button
                type="submit"
                disabled={authLoading}
                className="w-full min-h-[48px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] font-medium text-base py-3.5 transition-colors cursor-pointer"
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
                className="w-full text-sm text-[#C2A66B] hover:text-[#D8BF87] py-1.5 cursor-pointer"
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
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="nombre@estudio.com"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="block text-sm font-medium text-[#DDE2DC]">
                    Contraseña
                  </label>
                  <button
                    type="button"
                    onClick={() => setShowAuthPassword((v) => !v)}
                    className="text-xs text-[#C2A66B] hover:text-[#D8BF87] cursor-pointer"
                  >
                    {showAuthPassword ? "Ocultar" : "Mostrar"}
                  </button>
                </div>
                <input
                  type={showAuthPassword ? "text" : "password"}
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl border border-white/15 bg-[#0E1210]/80 px-4 py-3 text-base text-[#F7F6F2] placeholder-[#7C857D] focus:border-[#B89B5E] focus:outline-none focus:ring-2 focus:ring-[#B89B5E]/30"
                />
              </div>

              <button
                type="submit"
                disabled={authLoading}
                className="w-full min-h-[48px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] font-medium text-base py-3.5 transition-colors cursor-pointer"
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
    { id: "templates", label: "Plantillas de escritos" },
    { id: "deadlines", label: "Plazos procesales", badge: urgentDeadlinesCount },
    { id: "team", label: role === "admin" ? "Equipo e invitaciones" : "Equipo del estudio" },
    ...(role === "admin"
      ? [
          { id: "emergency", label: "Acceso de emergencia" },
          { id: "audit", label: "Registro de auditoría" },
        ]
      : []),
  ];

  const activeSectionTitle =
    activeTab === "account"
      ? "Mi cuenta"
      : navItems.find((item) => item.id === activeTab)?.label || "Lacre";

  const displayName = accountInfo?.full_name || userEmail || "Sesión activa";

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-[#F7F6F2] text-[#1C1E1C]">
      {/* Barra superior fija en móvil (Drawer hamburguesa) */}
      <header className="md:hidden sticky top-0 z-30 flex items-center justify-between gap-3 bg-[#121614] text-[#F7F6F2] px-4 py-3 border-b border-white/10 shadow-sm">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Abrir menú de navegación"
            aria-expanded={mobileMenuOpen}
            className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/[0.05] text-[#F7F6F2] active:bg-white/[0.12] cursor-pointer shrink-0"
          >
            <MenuIcon className="h-5 w-5" />
          </button>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="font-editorial text-2xl leading-none font-medium text-[#F7F6F2]">
                Lacre
              </span>
              {urgentDeadlinesCount > 0 && activeTab !== "deadlines" && (
                <span className="inline-flex h-2 w-2 rounded-full bg-[#C2A66B]" title="Plazos urgentes" />
              )}
            </div>
            <p className="text-xs text-[#C5CCC4] truncate mt-0.5">{activeSectionTitle}</p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => navigateToTab("account")}
          aria-label="Ir a Mi cuenta"
          className="shrink-0 rounded-full ring-2 ring-transparent focus:ring-[#C2A66B]/60 cursor-pointer"
        >
          <UserAvatar
            name={accountInfo?.full_name}
            email={userEmail}
            avatarData={accountInfo?.avatar_data}
            size="sm"
            dark
          />
        </button>
      </header>

      {/* Backdrop del drawer en móvil */}
      {mobileMenuOpen && (
        <div
          aria-hidden="true"
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-xs md:hidden"
        />
      )}

      {/* Sidebar: Drawer deslizable en móvil, fija en escritorio */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-[82vw] max-w-xs md:w-72 shrink-0 bg-[#121614] text-[#F7F6F2] flex flex-col justify-between border-r border-white/10 transition-transform duration-200 ease-out md:sticky md:top-0 md:h-screen md:translate-x-0 overflow-y-auto ${
          mobileMenuOpen ? "translate-x-0 shadow-2xl" : "-translate-x-full"
        }`}
      >
        <div className="p-5 sm:p-6">
          <div className="pb-5 border-b border-white/10 flex items-start justify-between gap-2">
            <div>
              <p className="text-xs uppercase tracking-[0.22em] text-[#C2A66B]">
                Bóveda Jurídica
              </p>
              <h1 className="font-editorial text-4xl font-medium tracking-tight text-[#F7F6F2] mt-1">
                Lacre
              </h1>
            </div>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Cerrar menú"
              className="md:hidden inline-flex h-9 w-9 items-center justify-center rounded-lg border border-white/15 text-[#D4DAD2] hover:bg-white/[0.08] cursor-pointer"
            >
              <CloseIcon />
            </button>
          </div>

          {/* Tarjeta de perfil */}
          <div className="mt-5 mb-6 rounded-xl bg-white/[0.05] border border-white/12 p-3.5">
            <div className="flex items-center gap-3">
              <UserAvatar
                name={accountInfo?.full_name}
                email={userEmail}
                avatarData={accountInfo?.avatar_data}
                size="md"
                dark
              />
              <div className="min-w-0 flex-1">
                <p className="text-[15px] font-medium text-[#F7F6F2] truncate" title={displayName}>
                  {displayName}
                </p>
                {accountInfo?.full_name && (
                  <p className="text-[13px] text-[#C5CCC4] truncate" title={userEmail}>
                    {userEmail}
                  </p>
                )}
                <span className="mt-1.5 inline-block rounded-md border border-[#C2A66B]/40 bg-[#C2A66B]/12 px-2 py-0.5 text-xs font-medium text-[#DFC893]">
                  {role === "admin" ? "Administrador del estudio" : "Abogado"}
                </span>
              </div>
            </div>

            <div className="mt-3.5 pt-3 border-t border-white/10 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => navigateToTab("account")}
                className={`min-h-[38px] rounded-lg px-3 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  activeTab === "account"
                    ? "bg-[#3E5236] text-[#F7F6F2] border border-[#5B7550]/60"
                    : "border border-white/15 bg-white/[0.03] text-[#E6EAE4] hover:bg-white/[0.1]"
                }`}
              >
                Mi cuenta
              </button>
              <button
                type="button"
                onClick={() => handleLogout()}
                className="min-h-[38px] rounded-lg border border-white/15 bg-transparent hover:bg-[#7D222D]/30 hover:border-[#B8505C]/50 px-3 py-2 text-xs font-medium text-[#E6EAE4] transition-colors cursor-pointer"
              >
                Cerrar sesión
              </button>
            </div>
          </div>

          <nav className="space-y-1.5">
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigateToTab(item.id)}
                  className={`w-full min-h-[46px] flex items-center justify-between gap-2 text-left rounded-xl px-4 py-3 text-[15px] font-medium transition-colors cursor-pointer ${
                    active
                      ? "bg-[#3E5236] text-[#F7F6F2] border border-[#5B7550]/60"
                      : "text-[#D4DAD2] hover:bg-white/[0.06] hover:text-[#F7F6F2] border border-transparent"
                  }`}
                >
                  <span>{item.label}</span>
                  {item.badge > 0 && (
                    <span
                      className={`inline-flex items-center justify-center min-w-[22px] h-[22px] rounded-full px-1.5 text-xs font-semibold ${
                        active
                          ? "bg-[#C2A66B] text-[#121614]"
                          : "bg-[#7D222D] text-[#F7F6F2]"
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="px-6 py-4 border-t border-white/10 text-xs text-[#9AA39B]">
          Bóveda cifrada · AES-256-GCM
        </div>
      </aside>

      {/* Contenido principal */}
      <main className="flex-1 p-4 sm:p-7 lg:p-10 max-w-6xl w-full mx-auto">
        {errorMsg && (
          <div className="mb-5 flex items-start justify-between gap-4 rounded-xl border border-[#E3C1C6] bg-[#F9ECEE] px-4 sm:px-5 py-3.5 text-[15px] text-[#7D222D]">
            <span className="break-words">{errorMsg}</span>
            <button
              type="button"
              onClick={() => setErrorMsg("")}
              className="text-sm font-semibold underline shrink-0 cursor-pointer"
            >
              Ocultar
            </button>
          </div>
        )}

        {successMsg && (
          <div className="mb-5 flex items-start justify-between gap-4 rounded-xl border border-[#C8D4C2] bg-[#EEF2EB] px-4 sm:px-5 py-3.5 text-[15px] text-[#3E5236]">
            <span className="break-words">{successMsg}</span>
            <button
              type="button"
              onClick={() => setSuccessMsg("")}
              className="text-sm font-semibold underline shrink-0 cursor-pointer"
            >
              Ocultar
            </button>
          </div>
        )}

        {/* === FIN PASADA 2 (pegar Pasada 3 justo debajo de esta linea) === */}
 {/* ==================== TAB: EXPEDIENTES ==================== */}
        {activeTab === "cases" && (
          <div className="space-y-6 sm:space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
              <div>
                <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                  Expedientes y documentos
                </h2>
                <p className="mt-1.5 text-[15px] text-[#444A43]">
                  Secreto profesional activo: solo ves expedientes de tu titularidad o donde recibiste permiso explícito.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowNewCaseFormMobile((v) => !v)}
                className="sm:hidden w-full min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-4 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
              >
                {showNewCaseFormMobile ? "Ocultar formulario" : "+ Abrir nuevo expediente"}
              </button>
            </div>

            {/* Nuevo expediente */}
            <form
              onSubmit={handleCreateCase}
              className={`${
                showNewCaseFormMobile ? "block" : "hidden sm:block"
              } rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 shadow-xs`}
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
                <div className="sm:col-span-3">
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Estado inicial en lenguaje llano (para Portal de Cliente)
                  </label>
                  <input
                    type="text"
                    maxLength={500}
                    value={newCaseStatusNote}
                    onChange={(e) => setNewCaseStatusNote(e.target.value)}
                    placeholder="Ej. En trámite — preparando presentación inicial"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
              </div>
              <div className="mt-4">
                <button
                  type="submit"
                  className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  Crear expediente
                </button>
              </div>
            </form>

            {/* Listado + detalle */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <section className="lg:col-span-5 rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
                <div className="flex items-center justify-between gap-2 mb-3">
                  <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                    Mis expedientes ({filteredCases.length})
                  </h3>
                </div>

                {cases.length > 0 && (
                  <div className="relative mb-4">
                    <SearchIcon className="h-4 w-4 text-[#6B716A] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="search"
                      value={caseSearch}
                      onChange={(e) => setCaseSearch(e.target.value)}
                      placeholder="Buscar por carátula, código o titular..."
                      className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] pl-10 pr-4 py-2.5 text-base sm:text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                    />
                  </div>
                )}

                {cases.length === 0 ? (
                  <p className="text-[15px] text-[#4A5049]">
                    Todavía no tenés expedientes propios ni compartidos.
                  </p>
                ) : filteredCases.length === 0 ? (
                  <p className="text-[15px] text-[#4A5049]">
                    No hay expedientes que coincidan con "{caseSearch}".
                  </p>
                ) : (
                  <div className="space-y-3">
                    {filteredCases.map((c) => {
                      const isSelected = selectedCase?.id === c.id;
                      const badge = accessBadge(c.access_level);
                      return (
                        <button
                          key={c.id}
                          type="button"
                          onClick={() => handleSelectCase(c)}
                          className={`w-full text-left rounded-xl border p-4 transition-colors cursor-pointer ${
                            isSelected
                              ? "border-[#3E5236] bg-[#EEF2EB]"
                              : "border-[#E4E1D8] bg-[#FCFBF9] hover:bg-[#F3F1EA]"
                          }`}
                        >
                          <div className="flex flex-wrap items-center gap-2 mb-1.5">
                            <span
                              className={`inline-block rounded-md border px-2 py-0.5 text-xs font-semibold ${badge.cls}`}
                            >
                              {badge.label}
                            </span>
                            {c.status === "closed" && (
                              <span className="inline-block rounded-md border border-[#D8D4C8] bg-[#ECEAE2] px-2 py-0.5 text-xs font-semibold text-[#4E544D]">
                                Cerrado
                              </span>
                            )}
                          </div>
                          <p className="text-base font-semibold text-[#1C1E1C] break-words">
                            {c.title}
                          </p>
                          <div className="mt-1.5 flex flex-wrap items-center gap-2 text-sm text-[#444A43]">
                            {c.reference_code && (
                              <span className="font-code text-xs rounded-md bg-white border border-[#DCD8CC] px-2 py-0.5 text-[#3B403A]">
                                {c.reference_code}
                              </span>
                            )}
                            {c.access_level !== "owner" && (
                              <span className="truncate">Titular: {c.owner_name || c.owner_email}</span>
                            )}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>

              <section ref={caseDetailRef} className="lg:col-span-7 space-y-6 scroll-mt-20">
                {/* Documentos del expediente */}
                <div
                  onDragOver={(e) => {
                    if (!canUploadSelected) return;
                    e.preventDefault();
                    setIsDraggingFile(true);
                  }}
                  onDragLeave={() => setIsDraggingFile(false)}
                  onDrop={handleDropDocument}
                  className={`rounded-2xl border bg-white p-5 sm:p-6 transition-colors ${
                    isDraggingFile
                      ? "border-[#3E5236] bg-[#EEF2EB]/50 ring-2 ring-[#3E5236]/20"
                      : "border-[#E4E1D8]"
                  }`}
                >
                  {!selectedCase ? (
                    <p className="text-[15px] text-[#4A5049]">
                      Seleccioná un expediente para ver sus documentos, portal de cliente y permisos.
                    </p>
                  ) : (
                    <>
                      <div className="flex flex-col gap-4 pb-5 border-b border-[#E4E1D8]">
                        <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`inline-block rounded-md border px-2.5 py-0.5 text-xs font-semibold ${
                                  accessBadge(selectedCase.access_level).cls
                                }`}
                              >
                                {accessBadge(selectedCase.access_level).label}
                              </span>
                              {selectedCase.status === "closed" && (
                                <span className="inline-block rounded-md border border-[#D8D4C8] bg-[#ECEAE2] px-2.5 py-0.5 text-xs font-semibold text-[#4E544D]">
                                  Causa cerrada
                                </span>
                              )}
                            </div>
                            <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mt-1.5 break-words">
                              {selectedCase.title}
                            </h3>
                            <p className="text-sm text-[#444A43] mt-0.5 break-words">
                              Propietario:{" "}
                              <strong className="font-medium">
                                {selectedCase.owner_name
                                  ? `${selectedCase.owner_name} (${selectedCase.owner_email})`
                                  : selectedCase.owner_email}
                              </strong>
                            </p>
                            <div className="mt-3 flex flex-wrap items-center gap-2">
                              <CustodyPdfButton
                                token={token}
                                caseId={selectedCase.id}
                                caseTitle={selectedCase.title}
                                onNotify={setSuccessMsg}
                              />
                              <ExportZipButton
                                token={token}
                                caseId={selectedCase.id}
                                caseTitle={selectedCase.title}
                                onNotify={setSuccessMsg}
                              />
                            </div>
                          </div>

                          {selectedCase.access_level === "owner" && selectedCase.status === "open" && (
                            <button
                              type="button"
                              onClick={() => handleCloseCase(selectedCase)}
                              className="w-full sm:w-auto min-h-[42px] rounded-xl border border-[#7D222D]/40 text-[#7D222D] hover:bg-[#F9ECEE] px-4 py-2 text-sm font-medium transition-colors cursor-pointer shrink-0"
                            >
                              Cerrar causa
                            </button>
                          )}
                        </div>

                        {canUploadSelected && (
                          <div className="rounded-xl border border-dashed border-[#C8D4C2] bg-[#F7F9F6] p-3.5 sm:p-4">
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                              <label className="min-h-[46px] inline-flex items-center justify-center gap-2 rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-4 py-2.5 text-sm font-medium transition-colors cursor-pointer">
                                <UploadIcon />
                                <span>{uploading ? "Cifrando y guardando..." : "Subir archivo / PDF"}</span>
                                <input
                                  type="file"
                                  className="hidden"
                                  disabled={uploading}
                                  onChange={handleUploadDocument}
                                />
                              </label>

                              <label className="min-h-[46px] inline-flex items-center justify-center gap-2 rounded-xl border border-[#3E5236] bg-white hover:bg-[#EEF2EB] text-[#3E5236] px-4 py-2.5 text-sm font-medium transition-colors cursor-pointer">
                                <CameraIcon />
                                <span>{uploading ? "Procesando..." : "Foto / Escanear"}</span>
                                <input
                                  type="file"
                                  accept="image/*"
                                  capture="environment"
                                  className="hidden"
                                  disabled={uploading}
                                  onChange={handleUploadDocument}
                                />
                              </label>
                            </div>
                            <p className="hidden sm:block mt-2 text-xs text-[#4A5049] text-center">
                              También podés arrastrar y soltar un documento sobre este panel para cifrarlo con AES-256-GCM (máx. 25 MB).
                            </p>
                          </div>
                        )}
                      </div>

                      <div className="mt-5 space-y-3">
                        {documents.length === 0 ? (
                          <p className="text-[15px] text-[#4A5049]">
                            Este expediente aún no tiene documentos en bóveda.
                          </p>
                        ) : (
                          documents.map((doc) => {
                            const docName = doc.filename || doc.original_name || "Documento";
                            const docHash = doc.sha256 || doc.sha256_hex || "";
                            const isVisible = Boolean(doc.client_visible);
                            return (
                              <div
                                key={doc.id}
                                className="flex flex-col gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                              >
                                <div className="min-w-0">
                                  <div className="flex flex-wrap items-center gap-2 mb-1">
                                    <span
                                      className={`inline-block rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                                        isVisible
                                          ? "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                                          : "bg-[#F2F1EC] text-[#4E544D] border-[#D8D4C8]"
                                      }`}
                                    >
                                      {isVisible ? "Visible en portal cliente" : "Solo interno"}
                                    </span>
                                  </div>
                                  <p className="text-base font-medium text-[#1C1E1C] break-words">
                                    {docName}
                                  </p>
                                  <p className="text-sm text-[#444A43] mt-0.5">
                                    {formatBytes(doc.size_bytes)} · {formatDateTime(doc.created_at)}
                                    {(doc.uploaded_by_name || doc.uploaded_by_email) &&
                                      ` · Subido por ${doc.uploaded_by_name || doc.uploaded_by_email}`}
                                  </p>
                                  {docHash && (
                                    <button
                                      type="button"
                                      onClick={() => handleCopyDocHash(doc)}
                                      title={`Copiar sello SHA-256 completo:\n${docHash}`}
                                      className={`mt-2 inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs transition-colors cursor-pointer ${
                                        copiedDocHashId === doc.id
                                          ? "border-[#C8D4C2] bg-[#EEF2EB] text-[#3E5236] font-semibold"
                                          : "border-[#D8D4C8] bg-white text-[#4A5049] hover:bg-[#F3F1EA]"
                                      }`}
                                    >
                                      <span className="font-code">
                                        {copiedDocHashId === doc.id
                                          ? "Sello digital copiado ✓"
                                          : `SHA-256: ${docHash.slice(0, 10)} · Copiar`}
                                      </span>
                                    </button>
                                  )}
                                </div>

                                <div className="flex flex-wrap items-center gap-2 pt-1">
                                  <button
                                    type="button"
                                    onClick={() => handleDownloadDocument(doc)}
                                    className="flex-1 sm:flex-none min-h-[42px] rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] px-4 py-2 text-sm font-medium transition-colors cursor-pointer"
                                  >
                                    Descargar
                                  </button>

                                  {doc.can_edit && (
                                    <>
                                      <button
                                        type="button"
                                        disabled={togglingVisibilityId === doc.id}
                                        onClick={() => handleToggleDocVisibility(doc)}
                                        className={`flex-1 sm:flex-none min-h-[42px] rounded-xl border px-3.5 py-2 text-sm font-medium transition-colors cursor-pointer disabled:opacity-60 ${
                                          isVisible
                                            ? "border-[#D8D4C8] bg-white text-[#4E544D] hover:bg-[#F3F1EA]"
                                            : "border-[#3E5236]/50 bg-[#EEF2EB]/60 text-[#3E5236] hover:bg-[#EEF2EB]"
                                        }`}
                                      >
                                        {togglingVisibilityId === doc.id
                                          ? "Guardando..."
                                          : isVisible
                                          ? "Ocultar a cliente"
                                          : "Compartir a cliente"}
                                      </button>

                                      <label className="flex-1 sm:flex-none min-h-[42px] inline-flex items-center justify-center rounded-xl border border-[#855D1B]/50 text-[#855D1B] hover:bg-[#FBF6EB] px-4 py-2 text-sm font-medium transition-colors cursor-pointer">
                                        {replacingDocId === doc.id ? "Guardando..." : "Reemplazar"}
                                        <input
                                          type="file"
                                          className="hidden"
                                          disabled={replacingDocId === doc.id}
                                          onChange={(e) => handleReplaceDocument(doc, e)}
                                        />
                                      </label>
                                      <button
                                        type="button"
                                        onClick={() => handleDeleteDocument(doc)}
                                        className="flex-1 sm:flex-none min-h-[42px] rounded-xl border border-[#7D222D]/40 text-[#7D222D] hover:bg-[#F9ECEE] px-4 py-2 text-sm font-medium transition-colors cursor-pointer"
                                      >
                                        Eliminar
                                      </button>
                                    </>
                                  )}
                                </div>
                              </div>
                            );
                          })
                        )}
                      </div>
                    </>
                  )}
                </div>

                {/* Portal de Cliente "Cero Fricción" — Magic Links (Item 16) */}
                {selectedCase && (
                  <div className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-5">
                    <div>
                      <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                        Portal de cliente (solo lectura sin cuenta)
                      </h3>
                      <p className="text-sm text-[#444A43] mt-1">
                        Compartí el estado de la causa en lenguaje llano y únicamente los documentos marcados como visibles para cliente mediante un enlace temporal.
                      </p>
                    </div>

                    {/* Estado llano del expediente */}
                    <form onSubmit={handleSaveCaseClientStatus} className="space-y-3">
                      <div>
                        <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                          Estado visible para el cliente
                        </label>
                        <textarea
                          rows={2}
                          maxLength={500}
                          disabled={!canUploadSelected}
                          value={caseStatusDraft}
                          onChange={(e) => setCaseStatusDraft(e.target.value)}
                          placeholder="Ej. Demanda presentada. Esperando notificación judicial de audiencia."
                          className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] disabled:opacity-75 px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                        />
                      </div>
                      {canUploadSelected && (
                        <button
                          type="submit"
                          disabled={caseStatusSaving}
                          className="w-full sm:w-auto min-h-[42px] rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] disabled:opacity-60 px-4 py-2 text-sm font-medium transition-colors cursor-pointer"
                        >
                          {caseStatusSaving ? "Actualizando..." : "Guardar estado para cliente"}
                        </button>
                      )}
                    </form>

                    {/* Generar Magic Link */}
                    {canUploadSelected && (
                      <form
                        onSubmit={handleCreateMagicLink}
                        className="pt-4 border-t border-[#E4E1D8] grid grid-cols-1 sm:grid-cols-2 gap-4"
                      >
                        <div>
                          <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                            Nombre del cliente
                          </label>
                          <input
                            type="text"
                            required
                            maxLength={120}
                            value={mlClientName}
                            onChange={(e) => setMlClientName(e.target.value)}
                            placeholder="Ej. Juan Pérez"
                            className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                          />
                        </div>

                        <div>
                          <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                            DNI del cliente (opcional, 7–8 dígitos)
                          </label>
                          <input
                            type="text"
                            inputMode="numeric"
                            maxLength={8}
                            value={mlClientDni}
                            onChange={(e) => setMlClientDni(sanitizeDniInput(e.target.value))}
                            placeholder="Ej. 35123456"
                            className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base font-code text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                          />
                        </div>

                        <div>
                          <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                            Vigencia (horas, máx. 720)
                          </label>
                          <input
                            type="number"
                            min={1}
                            max={720}
                            value={mlHours}
                            onChange={(e) => setMlHours(e.target.value)}
                            className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                          />
                        </div>

                        <div>
                          <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                            Enviar por correo (opcional)
                          </label>
                          <input
                            type="email"
                            value={mlSendEmail}
                            onChange={(e) => setMlSendEmail(e.target.value)}
                            placeholder="cliente@correo.com"
                            className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                          />
                        </div>

                        <div className="sm:col-span-2">
                          <button
                            type="submit"
                            disabled={mlSaving}
                            className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-5 py-2.5 text-sm font-medium transition-colors cursor-pointer"
                          >
                            {mlSaving ? "Generando enlace..." : "Generar enlace temporal para cliente"}
                          </button>
                        </div>
                      </form>
                    )}

                    {/* Enlace recién generado */}
                    {latestMagicLink && (
                      <div className="rounded-xl border border-[#C8D4C2] bg-[#EEF2EB] p-4 space-y-2.5">
                        <p className="text-sm font-semibold text-[#2F4028]">
                          Enlace listo para compartir con {latestMagicLink.client_name}
                        </p>
                        <p className="font-code text-xs break-all rounded-lg border border-[#C8D4C2] bg-white px-3 py-2 text-[#1C1E1C]">
                          {latestMagicLink.local_url}
                        </p>
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => handleCopyPortalUrl(latestMagicLink.local_url)}
                            className="min-h-[38px] rounded-lg bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-3.5 py-1.5 text-xs font-medium cursor-pointer"
                          >
                            {copiedPortalUrl ? "Enlace copiado ✓" : "Copiar enlace"}
                          </button>
                          <a
                            href={latestMagicLink.local_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="min-h-[38px] inline-flex items-center rounded-lg border border-[#3E5236] bg-white text-[#3E5236] hover:bg-[#F7F9F6] px-3.5 py-1.5 text-xs font-medium"
                          >
                            Abrir vista previa
                          </a>
                        </div>
                      </div>
                    )}

                    {/* Historial de Magic Links */}
                    <div className="pt-4 border-t border-[#E4E1D8] space-y-2.5">
                      <p className="text-sm font-semibold text-[#3B403A]">
                        Enlaces emitidos ({caseMagicLinks.length})
                      </p>
                      {magicLinksLoading ? (
                        <p className="text-sm text-[#4A5049]">Cargando enlaces...</p>
                      ) : caseMagicLinks.length === 0 ? (
                        <p className="text-sm text-[#4A5049]">
                          Todavía no se emitieron enlaces de portal para este expediente.
                        </p>
                      ) : (
                        caseMagicLinks.map((ml) => (
                          <div
                            key={ml.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-3.5"
                          >
                            <div className="min-w-0">
                              <p className="text-sm font-semibold text-[#1C1E1C] break-words">
                                {ml.client_name || "Cliente"}
                                {ml.client_dni && (
                                  <span className="ml-2 font-code text-xs font-normal text-[#444A43]">
                                    DNI {ml.client_dni}
                                  </span>
                                )}
                              </p>
                              <p className="text-xs text-[#444A43] mt-0.5">
                                Vence: <span className="font-code">{formatDateTime(ml.expires_at)}</span> ·{" "}
                                Accesos: <strong>{ml.access_count}</strong>
                                {ml.last_accessed_at && ` · Último: ${formatDateTime(ml.last_accessed_at)}`}
                              </p>
                            </div>
                            {ml.active ? (
                              canUploadSelected ? (
                                <button
                                  type="button"
                                  onClick={() => handleRevokeMagicLink(ml.id)}
                                  className="w-full sm:w-auto min-h-[38px] rounded-lg border border-[#7D222D]/40 text-[#7D222D] hover:bg-[#F9ECEE] px-3 py-1.5 text-xs font-medium shrink-0 cursor-pointer"
                                >
                                  Revocar
                                </button>
                              ) : (
                                <span className="text-xs font-semibold text-[#3E5236]">Activo</span>
                              )
                            ) : (
                              <span className="text-xs font-medium text-[#4A5049]">
                                {ml.revoked_at ? "Revocado" : "Expirado"}
                              </span>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* Panel de permisos (exclusivo del Propietario) */}
                {selectedCase && selectedCase.access_level === "owner" && (
                  <div className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-5">
                    <div>
                      <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                        Permisos del expediente
                      </h3>
                      <p className="text-sm text-[#444A43] mt-1">
                        Otorgá acceso explícito a otros integrantes del estudio. Los visitantes nunca pueden modificar ni borrar archivos ajenos.
                      </p>
                    </div>

                    <form onSubmit={handleGrantPermission} className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      <div className="sm:col-span-2">
                        <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                          Integrante del estudio
                        </label>
                        <select
                          required
                          value={permGranteeId}
                          onChange={(e) => setPermGranteeId(e.target.value)}
                          className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                        >
                          <option value="">Seleccionar persona...</option>
                          {otherMembers.map((m) => (
                            <option key={m.id} value={m.id}>
                              {m.full_name ? `${m.full_name} (${m.email})` : m.email} —{" "}
                              {m.role === "admin" ? "Administrador" : "Abogado"}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                          Nivel de acceso
                        </label>
                        <select
                          value={permLevel}
                          onChange={(e) => setPermLevel(e.target.value)}
                          className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                        >
                          <option value="viewer">Observador (solo lectura)</option>
                          <option value="editor">Editor (sube y edita solo sus aportes)</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                          Duración
                        </label>
                        <select
                          value={permGrantType}
                          onChange={(e) => setPermGrantType(e.target.value)}
                          className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                        >
                          <option value="temporary">Temporal (horas)</option>
                          <option value="until_closed">Total hasta cerrar la causa</option>
                        </select>
                      </div>

                      {permGrantType === "temporary" && (
                        <div>
                          <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                            Horas de vigencia
                          </label>
                          <input
                            type="number"
                            min={1}
                            max={720}
                            value={permHours}
                            onChange={(e) => setPermHours(e.target.value)}
                            className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                          />
                        </div>
                      )}

                      <div className="sm:col-span-2 flex flex-wrap items-center gap-3">
                        <button
                          type="submit"
                          disabled={permSaving || otherMembers.length === 0}
                          className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-5 py-2.5 text-sm font-medium transition-colors cursor-pointer"
                        >
                          {permSaving ? "Otorgando permiso..." : "Otorgar permiso"}
                        </button>
                        {otherMembers.length === 0 && (
                          <span className="text-sm text-[#4A5049]">
                            Todavía no hay otros integrantes en el estudio para compartir este expediente.
                          </span>
                        )}
                      </div>
                    </form>

                    {casePermissions.length > 0 && (
                      <div className="pt-4 border-t border-[#E4E1D8] space-y-2.5">
                        <p className="text-sm font-semibold text-[#3B403A]">
                          Accesos registrados ({casePermissions.length})
                        </p>
                        {casePermissions.map((p) => (
                          <div
                            key={p.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-3.5"
                          >
                            <div className="min-w-0">
                              <p className="text-sm font-semibold text-[#1C1E1C] break-words">
                                {p.grantee_email} ·{" "}
                                {p.access_level === "editor" ? "Editor" : "Observador"}
                              </p>
                              <p className="text-xs text-[#444A43] mt-0.5">
                                {p.grant_type === "until_closed"
                                  ? "Vigente hasta cerrar la causa"
                                  : `Temporal · Vence: ${formatDateTime(p.expires_at)}`}
                                {!p.active && " · Inactivo / Revocado"}
                              </p>
                            </div>
                            {p.active ? (
                              <button
                                type="button"
                                onClick={() => handleRevokePermission(p.id)}
                                className="w-full sm:w-auto min-h-[38px] rounded-lg border border-[#7D222D]/40 text-[#7D222D] hover:bg-[#F9ECEE] px-3 py-1.5 text-xs font-medium shrink-0 cursor-pointer"
                              >
                                Revocar
                              </button>
                            ) : (
                              <span className="text-xs font-medium text-[#4A5049]">Finalizado</span>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </section>
            </div>
          </div>
        )}

        {/* ==================== TAB: PLANTILLAS DE ESCRITOS (ITEM 18) ==================== */}
        {activeTab === "templates" && (
          <div className="space-y-6 sm:space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div>
                <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                  Plantillas de escritos
                </h2>
                <p className="mt-1.5 text-[15px] text-[#444A43]">
                  Modelos cifrados con AES-256-GCM y autocompletado determinista de variables sin servicios de IA externos.
                </p>
              </div>
              <button
                type="button"
                onClick={handleStartCreateTemplate}
                className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-5 py-2.5 text-[15px] font-medium transition-colors cursor-pointer shrink-0"
              >
                + Nueva plantilla
              </button>
            </div>

            <form
            onSubmit={handleUploadDocxTemplate}
            className="rounded-2xl border border-[#D8D4C8] bg-white p-5 space-y-3"
          >
            <div>
              <h4 className="font-editorial text-xl font-medium text-[#1C1E1C]">
                Subir plantilla Word (.docx)
              </h4>
              <p className="text-xs text-[#6B7068] mt-0.5">
                Conserva membretes, tablas y estilos. Usá campos como{" "}
                <code className="font-code text-[#3E5236]">{"{{cliente}}"}</code>,{" "}
                <code className="font-code text-[#3E5236]">{"{{dni}}"}</code> o{" "}
                <code className="font-code text-[#3E5236]">{"{{fecha}}"}</code> dentro de tu documento.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <input
                type="text"
                maxLength={160}
                value={tplDocxTitle}
                onChange={(e) => setTplDocxTitle(e.target.value)}
                placeholder="Título de la plantilla (opcional)"
                className="rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
              />
              <input
                type="text"
                maxLength={60}
                value={tplDocxCategory}
                onChange={(e) => setTplDocxCategory(e.target.value)}
                placeholder="Categoría (ej. Civil, Laboral)"
                className="rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
              />
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center gap-3">
              <input
                type="file"
                accept=".docx,application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                onChange={(e) => {
                  const f = e.target.files?.[0] || null;
                  setTplDocxFile(f);
                  if (f && !tplDocxTitle.trim()) {
                    setTplDocxTitle(f.name.replace(/\.docx$/i, ""));
                  }
                }}
                className="block w-full text-xs text-[#3B403A] file:mr-3 file:rounded-lg file:border file:border-[#D8D4C8] file:bg-[#FCFBF9] file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-[#3E5236] hover:file:bg-[#EEF2EB] cursor-pointer"
              />
              <button
                type="submit"
                disabled={tplDocxBusy || !tplDocxFile}
                className="shrink-0 min-h-[38px] rounded-lg bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-50 text-[#F7F6F2] px-4 py-1.5 text-xs font-medium cursor-pointer"
              >
                {tplDocxBusy ? "Procesando..." : "Subir .docx"}
              </button>
            </div>
          </form>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              {/* Listado de plantillas */}
              <section className="lg:col-span-5 rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
                <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-3">
                  Biblioteca del estudio ({filteredTemplates.length})
                </h3>

                {templates.length > 0 && (
                  <div className="relative mb-4">
                    <SearchIcon className="h-4 w-4 text-[#6B716A] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="search"
                      value={templateSearch}
                      onChange={(e) => setTemplateSearch(e.target.value)}
                      placeholder="Buscar por título o categoría..."
                      className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] pl-10 pr-4 py-2.5 text-base sm:text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                    />
                  </div>
                )}

                {templatesLoading ? (
                  <p className="text-[15px] text-[#4A5049]">Cargando plantillas...</p>
                ) : templates.length === 0 ? (
                  <p className="text-[15px] text-[#4A5049]">
                    Todavía no hay plantillas guardadas. Creá la primera para reutilizar escritos del estudio.
                  </p>
                ) : filteredTemplates.length === 0 ? (
                  <p className="text-[15px] text-[#4A5049]">
                    No hay plantillas que coincidan con "{templateSearch}".
                  </p>
                ) : (
                  <div className="space-y-3">
                    {filteredTemplates.map((t) => {
                      const isSel = selectedTemplate?.id === t.id && tplEditorMode === "view";
                      return (
                        <button
                          key={t.id}
                          type="button"
                          onClick={() => handleSelectTemplate(t)}
                          className={`w-full text-left rounded-xl border p-4 transition-colors cursor-pointer ${
                            isSel
                              ? "border-[#3E5236] bg-[#EEF2EB]"
                              : "border-[#E4E1D8] bg-[#FCFBF9] hover:bg-[#F3F1EA]"
                          }`}
                        >
                          <span className="inline-block rounded-md border border-[#D8D4C8] bg-white px-2 py-0.5 text-[11px] font-semibold text-[#4E544D] mb-1.5">
                            {t.category || "General"}
                          </span>
                          {t.format === "docx" && (
                              <span className="ml-2 inline-block rounded-md border border-[#C8D4C2] bg-[#EEF2EB] px-2 py-0.5 text-[11px] font-semibold uppercase text-[#3E5236] mb-1.5">
                                WORD
                              </span>
                          )}
                          <p className="text-base font-semibold text-[#1C1E1C] break-words">
                            {t.title}
                          </p>
                          <p className="text-xs text-[#444A43] mt-1">
                            Actualizada: {formatDateTime(t.updated_at)}
                            {(t.created_by_name || t.created_by_email) &&
                              ` · ${t.created_by_name || t.created_by_email}`}
                          </p>
                        </button>
                      );
                    })}
                  </div>
                )}
              </section>

              {/* Editor o Renderizador de plantilla */}
              <section className="lg:col-span-7 space-y-6">
                {tplEditorMode === "create" || tplEditorMode === "edit" ? (
                  <form
                    onSubmit={handleSaveTemplate}
                    className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-4"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                        {tplEditorMode === "edit" ? "Editar plantilla cifrada" : "Nueva plantilla cifrada"}
                      </h3>
                      <button
                        type="button"
                        onClick={() => setTplEditorMode("view")}
                        className="text-sm text-[#4A5049] hover:text-[#1C1E1C] cursor-pointer"
                      >
                        Cancelar
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                      <div className="sm:col-span-2">
                        <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                          Título de la plantilla
                        </label>
                        <input
                          type="text"
                          required
                          maxLength={160}
                          value={tplTitle}
                          onChange={(e) => setTplTitle(e.target.value)}
                          placeholder="Ej. Carta documento reclamo laboral"
                          className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                        />
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                          Categoría
                        </label>
                        <input
                          type="text"
                          maxLength={60}
                          value={tplCategory}
                          onChange={(e) => setTplCategory(e.target.value)}
                          placeholder="Ej. Civil / Laboral"
                          className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                        />
                      </div>
                    </div>

                    <div>
                      <p className="text-xs font-medium text-[#3B403A] mb-1.5">
                        Insertar campo automático en el texto:
                      </p>
                      <div className="flex flex-wrap gap-1.5">
                        {TEMPLATE_AUTO_VARS.map((v) => (
                          <button
                            key={v.key}
                            type="button"
                            title={`${v.desc} (inserta {{${v.key}}})`}
                            onClick={() => setTplContent((prev) => `${prev}{{${v.key}}}`)}
                            className="rounded-lg border border-[#D8D4C8] bg-[#FCFBF9] hover:bg-[#EEF2EB] hover:border-[#C8D4C2] px-2.5 py-1 text-xs font-medium text-[#3E5236] cursor-pointer"
                          >
                            + {v.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div>
                      <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                        Cuerpo del escrito (usá {`{{variable}}`} para campos dinámicos)
                      </label>
                      <textarea
                        required
                        rows={12}
                        value={tplContent}
                        onChange={(e) => setTplContent(e.target.value)}
                        className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-3 font-code text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                      />
                    </div>

                    <div className="flex flex-wrap gap-3">
                      <button
                        type="submit"
                        disabled={tplSaving}
                        className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                      >
                        {tplSaving ? "Cifrando y guardando..." : "Guardar plantilla"}
                      </button>
                    </div>
                  </form>
                ) : templateDetailLoading ? (
                  <div className="rounded-2xl border border-[#E4E1D8] bg-white p-6">
                    <p className="text-[15px] text-[#4A5049]">Descifrando plantilla...</p>
                  </div>
                ) : !selectedTemplate ? (
                  <div className="rounded-2xl border border-[#E4E1D8] bg-white p-6 space-y-3">
                    <p className="text-[15px] text-[#4A5049]">
                      Seleccioná una plantilla de la lista para completar sus variables y generar un escrito, o creá una nueva.
                    </p>
                  </div>
                ) : (
                  <>
                    {/* Detalle + generador */}
                    <div className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-5">
                      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-4 border-b border-[#E4E1D8]">
                        <div className="min-w-0">
                          <span className="inline-block rounded-md border border-[#C8D4C2] bg-[#EEF2EB] px-2.5 py-0.5 text-xs font-semibold text-[#3E5236]">
                            {selectedTemplate.category || "General"}
                          </span>
                          <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mt-1.5 break-words">
                            {selectedTemplate.title}
                          </h3>
                          <p className="text-xs text-[#444A43] mt-0.5">
                            Última edición: {formatDateTime(selectedTemplate.updated_at)}
                          </p>
                        </div>

                        {selectedTemplate.can_edit && (
                          <div className="flex gap-2 shrink-0">
                            {selectedTemplate.format !== "docx" && (
                            <button
                              type="button"
                              onClick={handleStartEditTemplate}
                              className="min-h-[40px] rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] px-3.5 py-1.5 text-sm font-medium cursor-pointer"
                            >
                              Editar
                            </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleDeleteTemplate(selectedTemplate)}
                              className="min-h-[40px] rounded-xl border border-[#7D222D]/40 text-[#7D222D] hover:bg-[#F9ECEE] px-3.5 py-1.5 text-sm font-medium cursor-pointer"
                            >
                              Eliminar
                            </button>
                          </div>
                        )}
                      </div>

                      {selectedTemplate.format === "docx" && (
                        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] px-4 py-3 text-sm">
                          <span className="font-medium text-[#1C1E1C]">Formato de salida:</span>
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="radio"
                              name="renderOutputFormat"
                              value="docx"
                              checked={renderOutputFormat === "docx"}
                              onChange={() => setRenderOutputFormat("docx")}
                            />
                            <span>Word (.docx)</span>
                          </label>
                          <label className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="radio"
                              name="renderOutputFormat"
                              value="pdf"
                              checked={renderOutputFormat === "pdf"}
                              onChange={() => setRenderOutputFormat("pdf")}
                            />
                            <span>PDF con marca de agua (.pdf)</span>
                          </label>
                        </div>
                      )}

                      <form onSubmit={handleRenderTemplate} className="space-y-4">
                        <div>
                          <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                            Expediente para autocompletado (opcional)
                          </label>
                          <select
                            value={renderCaseId}
                            onChange={(e) => setRenderCaseId(e.target.value)}
                            className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                          >
                            <option value="">Sin vincular a expediente</option>
                            {cases.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.title}
                                {c.reference_code ? ` (${c.reference_code})` : ""}
                              </option>
                            ))}
                          </select>
                        </div>

                        {selectedTemplate.variables?.length > 0 && (
                          <div className="space-y-3">
                            <p className="text-sm font-semibold text-[#3B403A]">
                              Datos del escrito (dejá vacío para completar automáticamente desde el expediente o tu perfil)
                            </p>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                              {selectedTemplate.variables.map((v) => {
                                const meta = getTemplateVarMeta(v);
                                const val = renderVars[v] || "";
                                const placeholder =
                                  !renderCaseId && CASE_AUTO_VARS.has(v)
                                  ? "Completar manualmente (o vinculá un expediente)"
                                  : `Ingresar ${meta.label.toLowerCase()}`;

                                return (
                                  <div key={v}>
                                    <label className="block text-xs font-medium text-[#3B403A] mb-1">
                                      {meta.label}
                                    </label>
                                    {meta.kind === "date" ? (
                                      <input
                                        type="date"
                                        value={val}
                                        onChange={(e) =>
                                          setRenderVars((prev) => ({ ...prev, [v]: e.target.value }))
                                        }
                                        className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                                      />
                                    ) : meta.kind === "dni" ? (
                                      <input
                                        type="text"
                                        inputMode="numeric"
                                        maxLength={8}
                                        value={val}
                                        onChange={(e) =>
                                          setRenderVars((prev) => ({
                                            ...prev,
                                            [v]: sanitizeDniInput(e.target.value),
                                          }))
                                        }
                                        placeholder={placeholder}
                                        className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm font-code text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                                      />
                                    ) : meta.kind === "cuit" ? (
                                      <input
                                        type="text"
                                        inputMode="numeric"
                                        maxLength={11}
                                        value={val}
                                        onChange={(e) =>
                                          setRenderVars((prev) => ({
                                            ...prev,
                                            [v]: sanitizeCuitInput(e.target.value),
                                          }))
                                        }
                                        placeholder="11 dígitos sin guiones"
                                        className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm font-code text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                                      />
                                    ) : (
                                      <input
                                        type={meta.kind === "email" ? "email" : "text"}
                                        maxLength={240}
                                        value={val}
                                        onChange={(e) =>
                                          setRenderVars((prev) => ({ ...prev, [v]: e.target.value }))
                                        }
                                        placeholder={placeholder}
                                        className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                                      />
                                    )}
                                  </div>
                                );
                              })}
                            </div>
                          </div>
                        )}

                        <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-3.5 space-y-3">
                          <label className="flex items-center gap-2.5 text-sm text-[#1C1E1C] cursor-pointer">
                            <input
                              type="checkbox"
                              checked={renderSaveToCase}
                              onChange={(e) => setRenderSaveToCase(e.target.checked)}
                              className="h-4 w-4 accent-[#3E5236]"
                            />
                            <span>Guardar copia cifrada en la bóveda del expediente seleccionado</span>
                          </label>
                          {renderSaveToCase && (
                            <input
                              type="text"
                              value={renderFilename}
                              onChange={(e) => setRenderFilename(e.target.value)}
                              placeholder="Nombre de archivo (ej. escrito_demanda.txt)"
                              className="w-full rounded-xl border border-[#D8D4C8] bg-white px-3.5 py-2 text-sm font-code text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
                            />
                          )}
                        </div>

                        <button
                          type="submit"
                          disabled={renderBusy}
                          className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                        >
                          {renderBusy ? "Generando escrito..." : "Generar escrito"}
                        </button>
                      </form>
                    </div>

                    {/* Resultado renderizado */}
                    {renderOutput && (
                      <div className="rounded-2xl border border-[#C8D4C2] bg-white p-5 sm:p-6 space-y-4">
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                          <h4 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                            Escrito generado
                          </h4>
                          {renderOutput.format !== "docx" && renderOutput.format !== "pdf" && (
                            <div className="flex flex-wrap gap-2">
                              <button
                                type="button"
                                onClick={handleCopyRenderedText}
                                className="min-h-[38px] rounded-lg bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-4 py-1.5 text-xs font-medium cursor-pointer"
                              >
                                {copiedRenderText ? "Texto copiado ✓" : "Copiar texto"}
                              </button>
                              <button
                                type="button"
                                onClick={handleDownloadRenderedText}
                                className="min-h-[38px] rounded-lg border border-[#D8D4C8] text-[#3B403A] hover:bg-[#F3F1EA] px-3.5 py-1.5 text-xs font-medium cursor-pointer"
                              >
                                Descargar .txt
                              </button>
                            </div>
                          )}
                        </div>

                        {renderOutput.unresolved_variables?.length > 0 && (
                          <div className="rounded-xl border border-[#E8D6B3] bg-[#FBF6EB] px-4 py-3 text-xs text-[#855D1B]">
                            Campos pendientes sin completar:{" "}
                            <strong className="font-semibold">
                              {renderOutput.unresolved_variables
                                .map((u) => getTemplateVarMeta(u).label)
                                .join(", ")}
                            </strong>
                          </div>
                        )}

                        {renderOutput.format === "docx" || renderOutput.format === "pdf" ? (
                          <div className="rounded-xl border border-[#C8D4C2] bg-[#EEF2EB]/60 p-4 text-sm text-[#3E5236]">
                            Se descargó{" "}
                            <strong className="font-semibold">{renderOutput.filename}</strong>
                            {renderOutput.format === "pdf"
                              ? renderOutput.watermarked
                                ? " en PDF con marca de agua aplicada."
                                : " en formato PDF."
                              : " conservando el formato original del estudio."}
                          </div>
                        ) : (
                          <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-5 sm:p-6 whitespace-pre-wrap break-words text-[15px] leading-relaxed text-[#1C1E1C] max-h-[28rem] overflow-y-auto">
                            {renderOutput.rendered_text}
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}
              </section>
            </div>
          </div>
        )}
{/* ==================== TAB: PLAZOS PROCESALES ==================== */}
        {activeTab === "deadlines" && (
          <div className="space-y-6 sm:space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div>
                <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                  Plazos procesales
                </h2>
                <p className="mt-1.5 text-[15px] text-[#444A43]">
                  El vigilante automático envía alertas por correo cuando un vencimiento entra en las próximas 48 horas.
                </p>
              </div>

              <div className="flex flex-col sm:flex-row gap-2.5 shrink-0">
                <button
                  type="button"
                  onClick={() => setShowNewDeadlineFormMobile((v) => !v)}
                  className="sm:hidden w-full min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-4 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  {showNewDeadlineFormMobile ? "Ocultar formulario" : "+ Agendar vencimiento"}
                </button>
                {role === "admin" && (
                  <button
                    type="button"
                    onClick={handleDispatchAlerts}
                    disabled={dispatching}
                    className="w-full sm:w-auto min-h-[44px] rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] disabled:opacity-60 px-5 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                  >
                    {dispatching ? "Despachando..." : "Despachar alertas ahora (48h)"}
                  </button>
                )}
              </div>
            </div>
            <BusinessDaysCalculator
              token={token}
              isAdmin={role === "admin"}
              onApplyDate={(iso) => {
                setDlDueAt(iso.slice(0, 16));
                setShowNewDeadlineFormMobile(true);
              }}
            />
            <form
              onSubmit={handleCreateDeadline}
              className={`${
                showNewDeadlineFormMobile ? "block" : "hidden sm:block"
              } rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6`}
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
                    {writableCases.map((c) => (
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
                  className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  Guardar plazo
                </button>
              </div>
            </form>

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
                <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                  Agenda de vencimientos ({filteredDeadlines.length})
                </h3>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    { id: "all", label: "Todos" },
                    { id: "pending", label: "Pendientes" },
                    { id: "overdue", label: "Vencidos" },
                    { id: "completed", label: "Cumplidos" },
                  ].map((pill) => (
                    <button
                      key={pill.id}
                      type="button"
                      onClick={() => setDeadlineFilter(pill.id)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors cursor-pointer ${
                        deadlineFilter === pill.id
                          ? "bg-[#3E5236] text-[#F7F6F2] border-[#3E5236]"
                          : "bg-[#FCFBF9] text-[#4E544D] border-[#D8D4C8] hover:bg-[#F3F1EA]"
                      }`}
                    >
                      {pill.label}
                    </button>
                  ))}
                </div>
              </div>

              {filteredDeadlines.length === 0 ? (
                <p className="text-[15px] text-[#4A5049]">
                  No hay plazos para el filtro seleccionado.
                </p>
              ) : (
                <div className="space-y-3">
                  {filteredDeadlines.map((dl) => {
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
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span
                              className={`inline-block rounded-lg border px-2.5 py-0.5 text-xs font-semibold ${badgeClass}`}
                            >
                              {badgeLabel}
                            </span>
                            <p className="text-base font-semibold text-[#1C1E1C] break-words">
                              {dl.title}
                            </p>
                          </div>
                          <p className="text-sm text-[#444A43] mt-1 break-words">
                            Expediente:{" "}
                            <strong className="font-medium text-[#2F332E]">{dl.case_title}</strong>
                          </p>
                          <p className="text-sm text-[#444A43] mt-0.5">
                            Vence: <span className="font-code">{formatDateTime(dl.due_at)}</span>
                            {dl.notified_at && (
                              <span className="ml-2 text-[#3E5236] font-medium">
                                · Notificado por email
                              </span>
                            )}
                          </p>
                        </div>

                        {!isCompleted && dl.access_level !== "viewer" && (
                          <button
                            type="button"
                            onClick={() => handleCompleteDeadline(dl.id)}
                            className="w-full sm:w-auto min-h-[42px] rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] px-4 py-2 text-sm font-medium shrink-0 transition-colors cursor-pointer"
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

        {/* ==================== TAB: EQUIPO ==================== */}
        {activeTab === "team" && (
          <div className="space-y-6 sm:space-y-8">
            <div>
              <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                {role === "admin" ? "Equipo e invitaciones" : "Equipo del estudio"}
              </h2>
              <p className="mt-1.5 text-[15px] text-[#444A43]">
                Integrantes habilitados dentro del estudio para colaborar en expedientes mediante permisos explícitos.
              </p>
            </div>

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Integrantes activos ({teamMembers.length})
              </h3>
              <div className="space-y-3">
                {teamMembers.map((m) => (
                  <div
                    key={m.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                  >
                    <div className="flex items-center gap-3.5 min-w-0">
                      <UserAvatar
                        name={m.full_name}
                        email={m.email}
                        avatarData={m.avatar_data}
                        size="md"
                      />
                      <div className="min-w-0">
                        <p className="text-base font-medium text-[#1C1E1C] truncate">
                          {m.full_name || m.email}
                          {m.is_self && (
                            <span className="ml-2 text-xs font-semibold text-[#3E5236]">(Vos)</span>
                          )}
                        </p>
                        <p className="text-sm text-[#444A43] mt-0.5 truncate">
                          {m.full_name ? `${m.email} · ` : ""}
                          {m.dni ? `DNI ${m.dni} · ` : ""}
                          Alta: <span className="font-code">{formatDateTime(m.created_at)}</span>
                        </p>
                      </div>
                    </div>
                    <span
                      className={`inline-block rounded-lg border px-3 py-1 text-xs font-semibold shrink-0 self-start sm:self-center ${
                        m.role === "admin"
                          ? "bg-[#FBF6EB] text-[#855D1B] border-[#E8D6B3]"
                          : "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                      }`}
                    >
                      {m.role === "admin" ? "Administrador" : "Abogado"}
                    </span>
                  </div>
                ))}
              </div>
            </section>

            {role === "admin" && (
              <>
                <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-4">
                  <div>
                    <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                      Dominios institucionales autorizados ({allowedDomains.length})
                    </h3>
                    <p className="text-sm text-[#444A43] mt-1">
                      Solo se pueden emitir invitaciones a correos que pertenezcan a estos dominios.
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="flex flex-wrap gap-2.5">
                      {allowedDomains.length === 0 ? (
                        <span className="text-sm text-[#4A5049]">
                          No hay dominios autorizados cargados todavía.
                        </span>
                      ) : (
                        allowedDomains.map((dom) => (
                          <span
                            key={dom}
                            className="inline-flex items-center gap-2.5 rounded-full border border-[#D8D4C8] bg-[#FCFBF9] pl-3.5 pr-2 py-1.5 text-sm font-code text-[#1C1E1C]"
                          >
                            <span>@{dom}</span>
                            <button
                              type="button"
                              onClick={() => handleRemoveDomain(dom)}
                              disabled={domainBusy || allowedDomains.length <= 1}
                              className="rounded-full px-2 py-0.5 text-xs font-sans font-medium text-[#7D222D] hover:bg-[#F9ECEE] disabled:text-[#4A5049] disabled:opacity-50 disabled:hover:bg-transparent disabled:cursor-not-allowed cursor-pointer"
                            >
                              Quitar
                            </button>
                          </span>
                        ))
                      )}
                    </div>
                    {allowedDomains.length === 1 && (
                      <p className="text-sm text-[#4A5049]">
                        Debe quedar al menos un dominio autorizado para poder invitar integrantes.
                      </p>
                    )}
                  </div>

                  <form onSubmit={handleAddDomain} className="flex flex-col sm:flex-row gap-3 pt-1">
                    <input
                      type="text"
                      value={newDomain}
                      onChange={(e) => setNewDomain(e.target.value)}
                      placeholder="Ej. estudio.com.ar"
                      disabled={domainBusy}
                      className="flex-1 rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                    />
                    <button
                      type="submit"
                      disabled={domainBusy || !newDomain.trim()}
                      className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer shrink-0"
                    >
                      {domainBusy ? "Guardando..." : "Agregar dominio"}
                    </button>
                  </form>
                </section>

                <form
                  onSubmit={handleSendInvite}
                  className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6"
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
                        placeholder={
                          allowedDomains[0] ? `abogado@${allowedDomains[0]}` : "abogado@estudio.com"
                        }
                        className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                      />
                      {allowedDomains.length > 0 && (
                        <p className="mt-1.5 text-xs text-[#444A43]">
                          Dominios habilitados:{" "}
                          <span className="font-code">
                            {allowedDomains.map((d) => `@${d}`).join(", ")}
                          </span>
                        </p>
                      )}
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
                      className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                    >
                      {inviting ? "Enviando invitación..." : "Enviar invitación por correo"}
                    </button>
                  </div>
                </form>

                <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
                  <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                    Historial de invitaciones ({invitations.length})
                  </h3>
                  {invitations.length === 0 ? (
                    <p className="text-[15px] text-[#4A5049]">No hay invitaciones emitidas.</p>
                  ) : (
                    <div className="space-y-3">
                      {invitations.map((inv) => {
                        const isExpired = !inv.accepted_at && isIsoExpired(inv.expires_at);
                        const statusClass = inv.accepted_at
                          ? "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                          : isExpired
                          ? "bg-[#F9ECEE] text-[#7D222D] border-[#E3C1C6]"
                          : "bg-[#FBF6EB] text-[#855D1B] border-[#E8D6B3]";

                        const statusLabel = inv.accepted_at
                          ? "Activada"
                          : isExpired
                          ? "Expirada"
                          : "Pendiente";

                        return (
                          <div
                            key={inv.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                          >
                            <div className="min-w-0">
                              <p className="text-base font-medium text-[#1C1E1C] break-words">
                                {inv.email}
                              </p>
                              <p className="text-sm text-[#444A43] mt-0.5">
                                Rol: {inv.role === "admin" ? "Administrador" : "Abogado"} · Expira:{" "}
                                <span className="font-code">{formatDateTime(inv.expires_at)}</span>
                              </p>
                            </div>
                            <span
                              className={`inline-block rounded-lg border px-3 py-1 text-xs font-semibold shrink-0 self-start sm:self-center ${statusClass}`}
                            >
                              {statusLabel}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>
              </>
            )}
          </div>
        )}

        {/* ==================== TAB: MI CUENTA (CON DNI PARA MARCA DE AGUA) ==================== */}
        {activeTab === "account" && (
          <div className="space-y-6 sm:space-y-8">
            <div>
              <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                Mi cuenta
              </h2>
              <p className="mt-1.5 text-[15px] text-[#444A43]">
                Información de tu perfil institucional, identidad para sellos de trazabilidad y gestión de credenciales.
              </p>
            </div>

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Perfil institucional
              </h3>
              <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-[15px]">
                <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4">
                  <dt className="text-xs uppercase tracking-wider text-[#4A5049]">Correo</dt>
                  <dd className="mt-1 font-medium text-[#1C1E1C] break-words">
                    {accountInfo?.email || userEmail}
                  </dd>
                </div>
                <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4">
                  <dt className="text-xs uppercase tracking-wider text-[#4A5049]">Estudio</dt>
                  <dd className="mt-1 font-medium text-[#1C1E1C]">
                    {accountInfo?.tenant_name || "—"}
                  </dd>
                </div>
                <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4">
                  <dt className="text-xs uppercase tracking-wider text-[#4A5049]">Rol</dt>
                  <dd className="mt-1 font-medium text-[#1C1E1C]">
                    {(accountInfo?.role || role) === "admin" ? "Administrador del estudio" : "Abogado"}
                  </dd>
                </div>
                <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4">
                  <dt className="text-xs uppercase tracking-wider text-[#4A5049]">DNI registrado</dt>
                  <dd className="mt-1 font-code text-sm font-medium text-[#1C1E1C]">
                    {accountInfo?.dni || "Sin cargar"}
                  </dd>
                </div>
                <div className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4">
                  <dt className="text-xs uppercase tracking-wider text-[#4A5049]">Cuenta creada</dt>
                  <dd className="mt-1 font-code text-sm text-[#1C1E1C]">
                    {formatDateTime(accountInfo?.created_at)}
                  </dd>
                </div>
              </dl>
            </section>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Identidad opcional (Nombre + DNI + Foto) */}
              <form
                onSubmit={handleSaveProfile}
                className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-5"
              >
                <div>
                  <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                    Nombre, DNI y foto de perfil
                  </h3>
                  <p className="text-sm text-[#444A43] mt-1">
                    Tu DNI se estampa en la marca de agua de los PDFs descargados y autocompleta{" "}
                    <span className="font-code">{`{{abogado_dni}}`}</span> en plantillas.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-4">
                  <UserAvatar
                    name={profileName}
                    email={accountInfo?.email || userEmail}
                    avatarData={profileAvatar}
                    size="lg"
                  />
                  <div className="flex flex-wrap items-center gap-2.5">
                    <label className="min-h-[42px] inline-flex items-center rounded-xl border border-[#3E5236] text-[#3E5236] hover:bg-[#EEF2EB] px-4 py-2 text-sm font-medium transition-colors cursor-pointer">
                      {profileAvatar ? "Cambiar foto" : "Subir foto"}
                      <input
                        type="file"
                        accept="image/jpeg,image/png,image/webp"
                        className="hidden"
                        onChange={handleAvatarSelect}
                      />
                    </label>
                    {profileAvatar && (
                      <button
                        type="button"
                        onClick={() => setProfileAvatar("")}
                        className="min-h-[42px] rounded-xl border border-[#7D222D]/40 text-[#7D222D] hover:bg-[#F9ECEE] px-4 py-2 text-sm font-medium transition-colors cursor-pointer"
                      >
                        Quitar foto
                      </button>
                    )}
                  </div>
                </div>

                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Nombre y apellido (visible para tu estudio)
                  </label>
                  <input
                    type="text"
                    maxLength={120}
                    value={profileName}
                    onChange={(e) => setProfileName(e.target.value)}
                    placeholder="Ej. Dr. Martín Gómez"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>

                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    DNI (solo números, 7 u 8 dígitos)
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={8}
                    value={profileDni}
                    onChange={(e) => setProfileDni(sanitizeDniInput(e.target.value))}
                    placeholder="Ej. 38123456"
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base font-code text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                  <p className="mt-1 text-xs text-[#4A5049]">
                    Opcional: dejalo vacío para quitarlo de tu perfil.
                  </p>
                </div>

                <button
                  type="submit"
                  disabled={profileSaving}
                  className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  {profileSaving ? "Guardando perfil..." : "Guardar perfil"}
                </button>
              </form>

              {/* Cambiar contraseña */}
              <form
                onSubmit={handleChangePassword}
                className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-4"
              >
                <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                  Cambiar contraseña
                </h3>
                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Contraseña actual
                  </label>
                  <input
                    type="password"
                    required
                    autoComplete="current-password"
                    value={currentPw}
                    onChange={(e) => setCurrentPw(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Nueva contraseña (mínimo 10 caracteres)
                  </label>
                  <input
                    type="password"
                    required
                    minLength={10}
                    autoComplete="new-password"
                    value={newPw}
                    onChange={(e) => setNewPw(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-[#3B403A] mb-1.5">
                    Confirmar nueva contraseña
                  </label>
                  <input
                    type="password"
                    required
                    minLength={10}
                    autoComplete="new-password"
                    value={confirmNewPw}
                    onChange={(e) => setConfirmNewPw(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20"
                  />
                </div>
                <button
                  type="submit"
                  disabled={pwSaving}
                  className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-2.5 text-[15px] font-medium transition-colors cursor-pointer"
                >
                  {pwSaving ? "Actualizando..." : "Actualizar contraseña"}
                </button>
              </form>
            </div>
          </div>
        )}

        {/* ==================== TAB: MODO EMERGENCIA (BREAK-GLASS) ==================== */}
        {activeTab === "emergency" && role === "admin" && (
          <div className="space-y-6 sm:space-y-8">
            <div>
              <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                Acceso de emergencia (24 horas)
              </h2>
              <p className="mt-1.5 text-[15px] text-[#444A43]">
                Acceso temporal por 24 horas para continuidad operativa. Exige motivo obligatorio, notifica inmediatamente por correo al Propietario y sella el evento en la cadena SHA-256.
              </p>
            </div>

            {emergencyCaseId && (
              <form
                ref={emergencyFormRef}
                onSubmit={handleActivateEmergency}
                className="rounded-2xl border border-[#E3C1C6] bg-[#F9ECEE] p-5 sm:p-6 space-y-4 scroll-mt-20"
              >
                <h3 className="font-editorial text-2xl font-medium text-[#7D222D]">
                  Declarar motivo de emergencia
                </h3>
                <p className="text-sm text-[#6E232C]">
                  Expediente:{" "}
                  <strong>
                    {adminDirectory.find((c) => c.id === emergencyCaseId)?.title}
                  </strong>
                </p>
                <div>
                  <label className="block text-sm font-medium text-[#6E232C] mb-1.5">
                    Justificación obligatoria (mínimo 10 caracteres)
                  </label>
                  <textarea
                    required
                    minLength={10}
                    rows={3}
                    value={emergencyReason}
                    onChange={(e) => setEmergencyReason(e.target.value)}
                    placeholder="Ej. Licencia médica del abogado titular con vencimiento de apelación mañana."
                    className="w-full rounded-xl border border-[#E3C1C6] bg-white px-4 py-2.5 text-base text-[#1C1E1C] focus:border-[#7D222D] focus:outline-none focus:ring-2 focus:ring-[#7D222D]/20"
                  />
                </div>
                <div className="flex flex-col sm:flex-row gap-3">
                  <button
                    type="submit"
                    disabled={emergencyLoading}
                    className="w-full sm:w-auto min-h-[44px] rounded-xl bg-[#7D222D] hover:bg-[#661B24] disabled:opacity-60 text-[#F7F6F2] px-5 py-2.5 text-sm font-medium transition-colors cursor-pointer"
                  >
                    {emergencyLoading
                      ? "Activando y notificando..."
                      : "Confirmar acceso de emergencia (24h)"}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setEmergencyCaseId("");
                      setEmergencyReason("");
                    }}
                    className="w-full sm:w-auto min-h-[44px] rounded-xl border border-[#7D222D]/40 text-[#7D222D] hover:bg-white px-5 py-2.5 text-sm font-medium cursor-pointer"
                  >
                    Cancelar
                  </button>
                </div>
              </form>
            )}

            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
              <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C] mb-4">
                Directorio mínimo de causas del estudio ({adminDirectory.length})
              </h3>
              {adminDirectory.length === 0 ? (
                <p className="text-[15px] text-[#4A5049]">No hay expedientes en el estudio.</p>
              ) : (
                <div className="space-y-3">
                  {adminDirectory.map((c) => {
                    const badge = accessBadge(c.access_level);
                    return (
                      <div
                        key={c.id}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`inline-block rounded-md border px-2 py-0.5 text-xs font-semibold ${badge.cls}`}
                            >
                              {badge.label}
                            </span>
                            {c.reference_code && (
                              <span className="font-code text-xs rounded-md bg-white border border-[#DCD8CC] px-2 py-0.5 text-[#3B403A]">
                                {c.reference_code}
                              </span>
                            )}
                          </div>
                          <p className="text-base font-semibold text-[#1C1E1C] mt-1 break-words">
                            {c.title}
                          </p>
                          <p className="text-sm text-[#444A43] mt-0.5 break-words">
                            Propietario: <strong className="font-medium">{c.owner_email}</strong>
                            {c.emergency_active && (
                              <span className="ml-2 text-[#7D222D] font-medium">
                                · Emergencia vence: {formatDateTime(c.emergency_expires_at)}
                              </span>
                            )}
                          </p>
                        </div>

                        <div className="shrink-0">
                          {c.access_level === "owner" ? (
                            <span className="text-xs font-medium text-[#444A43]">Sos propietario</span>
                          ) : c.emergency_active ? (
                            <button
                              type="button"
                              onClick={() => handleEndEmergency(c.id)}
                              className="w-full sm:w-auto min-h-[42px] rounded-xl border border-[#7D222D] text-[#7D222D] hover:bg-[#F9ECEE] px-4 py-2 text-sm font-medium cursor-pointer"
                            >
                              Finalizar emergencia
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleStartEmergency(c.id)}
                              className="w-full sm:w-auto min-h-[42px] rounded-xl bg-[#7D222D] hover:bg-[#661B24] text-[#F7F6F2] px-4 py-2 text-sm font-medium transition-colors cursor-pointer"
                            >
                              Activar emergencia (24h)
                            </button>
                          )}
                        </div>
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
          <div className="space-y-6 sm:space-y-8">
            <div>
              <h2 className="font-editorial text-3xl sm:text-4xl font-medium text-[#1C1E1C]">
                Registro de auditoría
              </h2>
              <p className="mt-1.5 text-[15px] text-[#444A43]">
                Consultá cada acción realizada en el estudio y verificá que ningún registro haya sido alterado.
              </p>
            </div>

            {/* Verificador de integridad */}
            <div className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                    Integridad de la cadena
                  </h3>
                  <p className="text-sm text-[#444A43] mt-0.5">
                    Comprueba el sello digital de cada registro para confirmar que el historial permanece intacto.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleVerifyAudit}
                  disabled={auditLoading}
                  className="w-full sm:w-auto min-h-[46px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-6 py-3 text-[15px] font-medium transition-colors cursor-pointer shrink-0"
                >
                  {auditLoading ? "Verificando cadena..." : "Verificar integridad"}
                </button>
              </div>

              {auditResult && (
                <div
                  className={`rounded-xl border p-5 sm:p-6 ${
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
                          Alteración detectada en registro ID:{" "}
                          <strong className="font-code">{auditResult.broken_at_id}</strong>
                        </p>
                        <p>Motivo: {auditResult.reason}</p>
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Historial filtrable y paginado */}
            <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6 space-y-5">
              <div>
                <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
                  Historial de eventos ({auditTotal})
                </h3>
                <p className="text-sm text-[#444A43] mt-0.5">
                  Ordenado del más reciente al más antiguo.
                </p>
              </div>

              {/* Filtros */}
              <form
                onSubmit={handleApplyAuditFilters}
                className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 pt-1"
              >
                <div>
                  <label className="block text-xs font-medium text-[#3B403A] mb-1">
                    Acción
                  </label>
                  <select
                    value={auditAction}
                    onChange={(e) => setAuditAction(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3 py-2.5 text-base sm:text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
                  >
                    <option value="">Todas las acciones</option>
                    {Object.entries(AUDIT_ACTION_META).map(([key, meta]) => (
                      <option key={key} value={key}>
                        {meta.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#3B403A] mb-1">
                    Responsable
                  </label>
                  <select
                    value={auditActorId}
                    onChange={(e) => setAuditActorId(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3 py-2.5 text-base sm:text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
                  >
                    <option value="">Todos los usuarios</option>
                    {teamMembers.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.full_name ? `${m.full_name} (${m.email})` : m.email}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#3B403A] mb-1">
                    Desde
                  </label>
                  <input
                    type="date"
                    value={auditFrom}
                    onChange={(e) => setAuditFrom(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3 py-2.5 text-base sm:text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#3B403A] mb-1">
                    Hasta
                  </label>
                  <input
                    type="date"
                    value={auditTo}
                    onChange={(e) => setAuditTo(e.target.value)}
                    className="w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3 py-2.5 text-base sm:text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
                  />
                </div>

                <div className="flex items-end gap-2">
                  <button
                    type="submit"
                    disabled={auditLogsLoading}
                    className="flex-1 min-h-[42px] rounded-xl bg-[#3E5236] hover:bg-[#4B6341] disabled:opacity-60 text-[#F7F6F2] px-4 py-2 text-sm font-medium transition-colors cursor-pointer"
                  >
                    Filtrar
                  </button>
                  <button
                    type="button"
                    onClick={handleClearAuditFilters}
                    className="min-h-[42px] rounded-xl border border-[#D8D4C8] text-[#4E544D] hover:bg-[#F3F1EA] px-3.5 py-2 text-sm font-medium cursor-pointer"
                  >
                    Limpiar
                  </button>
                </div>
              </form>

              {/* Listado de registros: Tarjetas en móvil + Tabla en escritorio */}
              {auditLogsLoading ? (
                <p className="text-[15px] text-[#4A5049] py-4">Cargando historial...</p>
              ) : auditLogs.length === 0 ? (
                <p className="text-[15px] text-[#4A5049] py-4">
                  No se encontraron eventos para los filtros seleccionados.
                </p>
              ) : (
                <>
                  {/* Vista Mobile: tarjetas apiladas */}
                  <div className="md:hidden space-y-3">
                    {auditLogs.map((log) => {
                      const meta = getAuditActionMeta(log.action);
                      const actorDisplay = getAuditActorDisplay(log);
                      const hashStr = log.entry_hash || "";

                      return (
                        <article
                          key={log.id}
                          className="rounded-xl border border-[#E4E1D8] bg-[#FCFBF9] p-4 space-y-2.5"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span
                              className={`inline-block rounded-md border px-2.5 py-0.5 text-xs font-semibold ${
                                meta.critical
                                  ? "bg-[#F9ECEE] text-[#7D222D] border-[#E3C1C6]"
                                  : "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                              }`}
                            >
                              {meta.label}
                            </span>
                            <span className="font-code text-xs text-[#4A5049] shrink-0">
                              #{log.id}
                            </span>
                          </div>

                          <div className="text-sm">
                            <p className="font-medium text-[#1C1E1C] break-words">
                              {log.target_label || `${log.target_type}: ${log.target_id}`}
                            </p>
                            <p className="text-xs text-[#444A43] mt-1">
                              Responsable:{" "}
                              <strong className="font-medium text-[#1C1E1C]">{actorDisplay}</strong>
                              {log.actor_name && log.actor_email && ` (${log.actor_email})`}
                            </p>
                            <p className="text-xs font-code text-[#4A5049] mt-0.5">
                              {formatDateTime(log.created_at)}
                            </p>
                          </div>

                          {log.detail && (
                            <p className="text-xs text-[#7D222D] bg-[#F9ECEE] border border-[#E3C1C6] rounded-lg px-2.5 py-1.5 break-words">
                              Motivo: {log.detail}
                            </p>
                          )}

                          {hashStr && (
                            <div className="pt-2 border-t border-[#EFECE4] flex items-center justify-between gap-2">
                              <span className="text-xs text-[#4A5049]">Sello SHA-256</span>
                              <button
                                type="button"
                                onClick={() => handleCopyHash(log)}
                                className={`min-h-[34px] rounded-lg border px-3 py-1 font-code text-xs transition-colors cursor-pointer ${
                                  copiedHashId === log.id
                                    ? "border-[#C8D4C2] bg-[#EEF2EB] text-[#3E5236] font-semibold"
                                    : "border-[#D8D4C8] bg-white text-[#4E544D] hover:bg-[#F3F1EA]"
                                }`}
                              >
                                {copiedHashId === log.id
                                  ? "Copiado ✓"
                                  : `${hashStr.slice(0, 10)} · Copiar`}
                              </button>
                            </div>
                          )}
                        </article>
                      );
                    })}
                  </div>

                  {/* Vista Escritorio: tabla */}
                  <div className="hidden md:block overflow-x-auto">
                    <table className="w-full text-left border-collapse text-sm">
                      <thead>
                        <tr className="border-b border-[#E4E1D8] text-xs uppercase tracking-wider text-[#4A5049]">
                          <th className="py-3 pr-4 font-medium">ID</th>
                          <th className="py-3 pr-4 font-medium">Fecha</th>
                          <th className="py-3 pr-4 font-medium">Responsable</th>
                          <th className="py-3 pr-4 font-medium">Evento</th>
                          <th className="py-3 pr-4 font-medium">Objeto / Detalle</th>
                          <th className="py-3 font-medium">Sello digital</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#EFECE4]">
                        {auditLogs.map((log) => {
                          const meta = getAuditActionMeta(log.action);
                          const actorDisplay = getAuditActorDisplay(log);
                          const hashStr = log.entry_hash || "";

                          return (
                            <tr key={log.id} className="align-top hover:bg-[#FCFBF9]">
                              <td className="py-3 pr-4 font-code text-xs text-[#4A5049]">
                                #{log.id}
                              </td>
                              <td className="py-3 pr-4 whitespace-nowrap font-code text-xs text-[#3B403A]">
                                {formatDateTime(log.created_at)}
                              </td>
                              <td className="py-3 pr-4">
                                <p className="font-medium text-[#1C1E1C]">{actorDisplay}</p>
                                {log.actor_name && log.actor_email && (
                                  <p className="text-xs text-[#4A5049]">{log.actor_email}</p>
                                )}
                              </td>
                              <td className="py-3 pr-4">
                                <span
                                  className={`inline-block rounded-md border px-2 py-0.5 text-xs font-semibold ${
                                    meta.critical
                                      ? "bg-[#F9ECEE] text-[#7D222D] border-[#E3C1C6]"
                                      : "bg-[#EEF2EB] text-[#3E5236] border-[#C8D4C2]"
                                  }`}
                                >
                                  {meta.label}
                                </span>
                              </td>
                              <td className="py-3 pr-4 max-w-sm">
                                <p
                                  className="text-sm font-medium text-[#1C1E1C] break-words"
                                  title={`${log.target_type}: ${log.target_id}`}
                                >
                                  {log.target_label || `${log.target_type}: ${log.target_id}`}
                                </p>
                                {log.detail && (
                                  <p className="mt-1 text-xs text-[#7D222D] bg-[#F9ECEE] border border-[#E3C1C6] rounded-md px-2 py-1">
                                    Motivo: {log.detail}
                                  </p>
                                )}
                              </td>
                              <td className="py-3 whitespace-nowrap">
                                {hashStr ? (
                                  <button
                                    type="button"
                                    onClick={() => handleCopyHash(log)}
                                    title={`Copiar SHA-256 completo:\n${hashStr}`}
                                    className={`rounded-lg border px-2.5 py-1 font-code text-xs transition-colors cursor-pointer ${
                                      copiedHashId === log.id
                                        ? "border-[#C8D4C2] bg-[#EEF2EB] text-[#3E5236] font-semibold"
                                        : "border-[#D8D4C8] bg-[#FCFBF9] text-[#4E544D] hover:bg-[#F3F1EA]"
                                    }`}
                                  >
                                    {copiedHashId === log.id ? "Copiado ✓" : hashStr.slice(0, 8)}
                                  </button>
                                ) : (
                                  <span className="text-xs text-[#4A5049]">—</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </>
              )}

              {/* Paginación */}
              {auditTotal > AUDIT_PAGE_SIZE && (
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-[#E4E1D8] text-sm">
                  <span className="text-[#444A43]">
                    Mostrando {auditOffset + 1}–{Math.min(auditOffset + auditLogs.length, auditTotal)} de{" "}
                    {auditTotal}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={auditOffset === 0 || auditLogsLoading}
                      onClick={() =>
                        loadAuditLogs(
                          Math.max(0, auditOffset - AUDIT_PAGE_SIZE),
                          appliedAuditFilters
                        )
                      }
                      className="flex-1 sm:flex-none min-h-[40px] rounded-xl border border-[#D8D4C8] px-3.5 py-1.5 text-sm font-medium text-[#1C1E1C] hover:bg-[#F3F1EA] disabled:opacity-45 cursor-pointer"
                    >
                      Anterior
                    </button>
                    <button
                      type="button"
                      disabled={auditOffset + AUDIT_PAGE_SIZE >= auditTotal || auditLogsLoading}
                      onClick={() =>
                        loadAuditLogs(auditOffset + AUDIT_PAGE_SIZE, appliedAuditFilters)
                      }
                      className="flex-1 sm:flex-none min-h-[40px] rounded-xl border border-[#D8D4C8] px-3.5 py-1.5 text-sm font-medium text-[#1C1E1C] hover:bg-[#F3F1EA] disabled:opacity-45 cursor-pointer"
                    >
                      Siguiente
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}