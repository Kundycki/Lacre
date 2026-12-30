import { useState } from 'react';
import { FileCheck2, Loader2 } from 'lucide-react';
import { api } from '../api';

export default function CustodyPdfButton({ token, caseId, caseTitle, onNotify, className = '' }) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleDownload = async () => {
    if (!token || !caseId || loading) return;
    setLoading(true);
    setError('');
    try {
      const { sha256 } = await api.downloadCustodyPdf(token, caseId, caseTitle);
      if (onNotify) {
        onNotify(`Constancia PDF descargada${sha256 ? ` (SHA-256: ${sha256.slice(0, 12)}...)` : ''}`);
      }
    } catch (err) {
      setError(err.message || 'No se pudo generar la constancia PDF');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="inline-flex flex-col items-start gap-1">
      <button
        type="button"
        onClick={handleDownload}
        disabled={loading || !caseId}
        className={`inline-flex items-center gap-2 rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2 text-sm font-medium text-[#1C1E1C] transition-colors hover:bg-[#F2EFE8] hover:border-[#C7C2B4] cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${className}`}
        title="Descargar Constancia de Integridad y Cadena de Custodia (PDF)"
      >
        {loading ? (
          <Loader2 className="h-4 w-4 animate-spin text-[#3E5236]" />
        ) : (
          <FileCheck2 className="h-4 w-4 text-[#3E5236]" />
        )}
        <span>{loading ? 'Generando PDF...' : 'Constancia PDF'}</span>
      </button>
      {error && <span className="text-xs text-red-700">{error}</span>}
    </div>
  );
}