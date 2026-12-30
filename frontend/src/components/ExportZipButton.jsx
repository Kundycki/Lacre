import { useState } from 'react';
import { FolderArchive, Loader2 } from 'lucide-react';
import { api } from '../api';

export default function ExportZipButton({ token, caseId, caseTitle, onNotify, className = '' }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleExport = async () => {
    if (!token || !caseId || loading) return;
    setLoading(true);
    setError('');
    try {
      const { sha256 } = await api.downloadCaseZip(token, caseId, caseTitle);
      if (onNotify) {
        onNotify(`Expediente exportado en ZIP${sha256 ? ` (SHA-256: ${sha256.slice(0, 12)}...)` : ''}`);
      }
    } catch (err) {
      setError(err.message || 'No se pudo exportar el expediente en ZIP');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="inline-flex flex-col items-start gap-1">
      <button
        type="button"
        onClick={handleExport}
        disabled={loading || !caseId}
        className={`inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 shadow-sm transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
        title="Descargar expediente completo en ZIP (documentos + manifest + constancia PDF)"
      >
        {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <FolderArchive className="h-4 w-4 text-emerald-600" />}
        <span>{loading ? 'Empaquetando ZIP...' : 'Exportar ZIP'}</span>
      </button>
      {error && <span className="text-xs text-red-600">{error}</span>}
    </div>
  );
}