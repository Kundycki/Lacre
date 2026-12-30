import { useEffect, useState } from 'react';
import { CalendarClock, CalendarPlus, ChevronDown, ChevronUp, Loader2, Trash2 } from 'lucide-react';
import { api } from '../api';

const SCOPE_LABELS = {
  national: 'Nacional',
  provincial: 'Provincial',
  judicial_recess: 'Feria judicial',
  custom: 'Asueto / Estudio',
};

function todayIso() {
  return new Date().toISOString().slice(0, 10);
}

export default function BusinessDaysCalculator({ token, isAdmin = false, onApplyDate }) {
  const [startDate, setStartDate] = useState(todayIso());
  const [businessDays, setBusinessDays] = useState(5);
  const [dueTime, setDueTime] = useState('12:00');
  const [calcLoading, setCalcLoading] = useState(false);
  const [calcError, setCalcError] = useState('');
  const [result, setResult] = useState(null);

  const [showHolidays, setShowHolidays] = useState(false);
  const [holidays, setHolidays] = useState([]);
  const [holidaysLoading, setHolidaysLoading] = useState(false);
  const [holidaysError, setHolidaysError] = useState('');

  const [newDate, setNewDate] = useState('');
  const [newEndDate, setNewEndDate] = useState('');
  const [newName, setNewName] = useState('');
  const [newScope, setNewScope] = useState('judicial_recess');
  const [savingHoliday, setSavingHoliday] = useState(false);

  const loadHolidays = async () => {
    if (!token) return;
    setHolidaysLoading(true);
    setHolidaysError('');
    try {
      const data = await api.getHolidays(token);
      setHolidays(data.holidays || []);
    } catch (err) {
      setHolidaysError(err.message || 'No se pudieron cargar los feriados');
    } finally {
      setHolidaysLoading(false);
    }
  };

  useEffect(() => {
    if (showHolidays && holidays.length === 0) {
      loadHolidays();
    }
  }, [showHolidays]);

  const handleCalculate = async (e) => {
    e.preventDefault();
    if (!token) return;
    setCalcLoading(true);
    setCalcError('');
    try {
      const data = await api.calculateBusinessDays(token, {
        start_date: startDate,
        business_days: businessDays,
        due_time: dueTime,
      });
      setResult(data);
    } catch (err) {
      setCalcError(err.message || 'No se pudo calcular el plazo');
      setResult(null);
    } finally {
      setCalcLoading(false);
    }
  };

  const handleAddHoliday = async (e) => {
    e.preventDefault();
    if (!token || !newDate || !newName.trim()) return;
    setSavingHoliday(true);
    setHolidaysError('');
    try {
      await api.createHoliday(token, {
        date: newDate,
        end_date: newEndDate || undefined,
        name: newName.trim(),
        scope: newScope,
      });
      setNewDate('');
      setNewEndDate('');
      setNewName('');
      await loadHolidays();
    } catch (err) {
      setHolidaysError(err.message || 'No se pudo guardar el feriado');
    } finally {
      setSavingHoliday(false);
    }
  };

  const handleDeleteHoliday = async (id) => {
    if (!token) return;
    setHolidaysError('');
    try {
      await api.deleteHoliday(token, id);
      setHolidays((prev) => prev.filter((h) => h.id !== id));
    } catch (err) {
      setHolidaysError(err.message || 'No se pudo eliminar el feriado');
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <CalendarClock className="h-5 w-5 text-indigo-600" />
          <h3 className="text-sm font-semibold text-slate-900">Calculadora de plazos procesales (días hábiles)</h3>
        </div>
        <button
          type="button"
          onClick={() => setShowHolidays((v) => !v)}
          className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100"
        >
          <span>Feriados y feria judicial</span>
          {showHolidays ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
        </button>
      </div>

      <form onSubmit={handleCalculate} className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        <label className="flex flex-col gap-1 text-xs font-medium text-slate-700">
          Notificación / Inicio
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            required
            className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm text-slate-900"
          />
        </label>

        <label className="flex flex-col gap-1 text-xs font-medium text-slate-700">
          Días hábiles
          <input
            type="number"
            min={1}
            max={365}
            value={businessDays}
            onChange={(e) => setBusinessDays(e.target.value)}
            required
            className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm text-slate-900"
          />
        </label>

        <label className="flex flex-col gap-1 text-xs font-medium text-slate-700">
          Hora límite
          <input
            type="time"
            value={dueTime}
            onChange={(e) => setDueTime(e.target.value)}
            required
            className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-sm text-slate-900"
          />
        </label>

        <div className="flex items-end">
          <button
            type="submit"
            disabled={calcLoading}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-600 px-3 py-2 text-sm font-medium text-white transition hover:bg-indigo-700 disabled:opacity-50"
          >
            {calcLoading && <Loader2 className="h-4 w-4 animate-spin" />}
            <span>Calcular</span>
          </button>
        </div>
      </form>

      {calcError && <p className="mt-2 text-xs text-red-600">{calcError}</p>}

      {result && (
        <div className="mt-3 rounded-lg border border-indigo-100 bg-indigo-50/60 p-3 text-sm text-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="font-semibold text-indigo-950">
                Vencimiento: {result.due_date} ({dueTime} hs)
              </p>
              <p className="text-xs text-slate-600">
                Plazo de gracia: <strong>{result.grace_due_date} (09:30 hs)</strong> · {result.calendar_days_elapsed} días corridos · {result.skipped_weekends} días de fin de semana · {result.skipped_holidays_count} feriados saltados
              </p>
            </div>
            {onApplyDate && (
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => onApplyDate(result.due_at_iso)}
                  className="rounded-md bg-indigo-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-indigo-700"
                >
                  Usar vencimiento
                </button>
                <button
                  type="button"
                  onClick={() => onApplyDate(result.grace_due_at_iso)}
                  className="rounded-md border border-indigo-300 bg-white px-2.5 py-1 text-xs font-medium text-indigo-700 hover:bg-indigo-50"
                >
                  Usar gracia
                </button>
              </div>
            )}
          </div>

          {result.skipped_holidays?.length > 0 && (
            <ul className="mt-2 list-disc pl-5 text-xs text-slate-700">
              {result.skipped_holidays.map((h) => (
                <li key={`${h.date}-${h.name}`}>
                  <span className="font-mono">{h.date}</span> — {h.name} ({SCOPE_LABELS[h.scope] || h.scope})
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {showHolidays && (
        <div className="mt-4 border-t border-slate-200 pt-3">
          {isAdmin && (
            <form onSubmit={handleAddHoliday} className="mb-3 grid grid-cols-1 gap-2 rounded-lg bg-slate-50 p-3 sm:grid-cols-5">
              <input
                type="date"
                value={newDate}
                onChange={(e) => setNewDate(e.target.value)}
                required
                title="Fecha inicio"
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
              />
              <input
                type="date"
                value={newEndDate}
                onChange={(e) => setNewEndDate(e.target.value)}
                title="Fecha fin (opcional para feria judicial)"
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
              />
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Ej: Feria judicial de invierno"
                required
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs sm:col-span-1"
              />
              <select
                value={newScope}
                onChange={(e) => setNewScope(e.target.value)}
                className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs"
              >
                <option value="judicial_recess">Feria judicial</option>
                <option value="provincial">Feriado provincial</option>
                <option value="custom">Asueto / Estudio</option>
              </select>
              <button
                type="submit"
                disabled={savingHoliday}
                className="inline-flex items-center justify-center gap-1 rounded-md bg-slate-800 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-900 disabled:opacity-50"
              >
                {savingHoliday ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CalendarPlus className="h-3.5 w-3.5" />}
                <span>Agregar</span>
              </button>
            </form>
          )}

          {holidaysError && <p className="mb-2 text-xs text-red-600">{holidaysError}</p>}

          {holidaysLoading ? (
            <p className="text-xs text-slate-500">Cargando feriados...</p>
          ) : (
            <div className="max-h-48 overflow-y-auto rounded-lg border border-slate-200">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 text-slate-600">
                  <tr>
                    <th className="px-2.5 py-1.5">Fecha</th>
                    <th className="px-2.5 py-1.5">Motivo</th>
                    <th className="px-2.5 py-1.5">Tipo</th>
                    {isAdmin && <th className="px-2.5 py-1.5 text-right">Acción</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {holidays.map((h) => (
                    <tr key={h.id}>
                      <td className="px-2.5 py-1.5 font-mono text-slate-700">{h.date}</td>
                      <td className="px-2.5 py-1.5 text-slate-800">{h.name}</td>
                      <td className="px-2.5 py-1.5 text-slate-600">{SCOPE_LABELS[h.scope] || h.scope}</td>
                      {isAdmin && (
                        <td className="px-2.5 py-1.5 text-right">
                          {!h.is_global && (
                            <button
                              type="button"
                              onClick={() => handleDeleteHoliday(h.id)}
                              className="inline-flex items-center text-red-600 hover:text-red-800"
                              title="Eliminar feriado del estudio"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}