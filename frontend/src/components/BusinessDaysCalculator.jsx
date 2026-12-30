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

const INPUT_CLS =
  'w-full rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3.5 py-2.5 text-sm text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none focus:ring-2 focus:ring-[#3E5236]/20';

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
    <section className="rounded-2xl border border-[#E4E1D8] bg-white p-5 sm:p-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <CalendarClock className="h-5 w-5 text-[#3E5236]" />
          <h3 className="font-editorial text-2xl font-medium text-[#1C1E1C]">
            Calculadora de plazos procesales
          </h3>
        </div>
        <button
          type="button"
          onClick={() => setShowHolidays((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded-xl border border-[#D8D4C8] bg-[#FCFBF9] px-3 py-1.5 text-xs font-medium text-[#3B403A] transition-colors hover:bg-[#F2EFE8] cursor-pointer"
        >
          <span>Feriados y feria judicial</span>
          {showHolidays ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
        </button>
      </div>

      <form onSubmit={handleCalculate} className="grid grid-cols-1 gap-4 sm:grid-cols-4">
        <label className="flex flex-col gap-1.5 text-sm font-medium text-[#3B403A]">
          Notificación / Inicio
          <input
            type="date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            required
            className={INPUT_CLS}
          />
        </label>

        <label className="flex flex-col gap-1.5 text-sm font-medium text-[#3B403A]">
          Días hábiles
          <input
            type="number"
            min={1}
            max={365}
            value={businessDays}
            onChange={(e) => setBusinessDays(e.target.value)}
            required
            className={INPUT_CLS}
          />
        </label>

        <label className="flex flex-col gap-1.5 text-sm font-medium text-[#3B403A]">
          Hora límite
          <input
            type="time"
            value={dueTime}
            onChange={(e) => setDueTime(e.target.value)}
            required
            className={INPUT_CLS}
          />
        </label>

        <div className="flex items-end">
          <button
            type="submit"
            disabled={calcLoading}
            className="inline-flex min-h-[42px] w-full items-center justify-center gap-2 rounded-xl bg-[#3E5236] px-4 py-2.5 text-[15px] font-medium text-[#F7F6F2] transition-colors hover:bg-[#4B6341] cursor-pointer disabled:opacity-50"
          >
            {calcLoading && <Loader2 className="h-4 w-4 animate-spin" />}
            <span>Calcular</span>
          </button>
        </div>
      </form>

      {calcError && <p className="mt-2.5 text-xs text-red-700">{calcError}</p>}

      {result && (
        <div className="mt-4 rounded-xl border border-[#CBD4C1] bg-[#F2F5EE] p-4 text-sm text-[#1C1E1C]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="font-semibold text-[#2A3824]">
                Vencimiento: {result.due_date} ({dueTime} hs)
              </p>
              <p className="mt-0.5 text-xs text-[#444A43]">
                Plazo de gracia: <strong>{result.grace_due_date} (09:30 hs)</strong> · {result.calendar_days_elapsed} días corridos · {result.skipped_weekends} días de fin de semana · {result.skipped_holidays_count} feriados saltados
              </p>
            </div>
            {onApplyDate && (
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onApplyDate(result.due_at_iso)}
                  className="rounded-xl bg-[#3E5236] px-3 py-1.5 text-xs font-medium text-[#F7F6F2] transition-colors hover:bg-[#4B6341] cursor-pointer"
                >
                  Usar vencimiento
                </button>
                <button
                  type="button"
                  onClick={() => onApplyDate(result.grace_due_at_iso)}
                  className="rounded-xl border border-[#C6CEBC] bg-white px-3 py-1.5 text-xs font-medium text-[#2A3824] transition-colors hover:bg-[#FAF9F5] cursor-pointer"
                >
                  Usar gracia
                </button>
              </div>
            )}
          </div>

          {result.skipped_holidays?.length > 0 && (
            <ul className="mt-2.5 list-disc pl-5 text-xs text-[#3B403A]">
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
        <div className="mt-4 border-t border-[#E4E1D8] pt-4">
          {isAdmin && (
            <form onSubmit={handleAddHoliday} className="mb-3 grid grid-cols-1 gap-2.5 rounded-xl border border-[#E4E1D8] bg-[#F7F6F2] p-3 sm:grid-cols-5">
              <input
                type="date"
                value={newDate}
                onChange={(e) => setNewDate(e.target.value)}
                required
                title="Fecha inicio"
                className="rounded-lg border border-[#D8D4C8] bg-white px-2.5 py-1.5 text-xs text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
              />
              <input
                type="date"
                value={newEndDate}
                onChange={(e) => setNewEndDate(e.target.value)}
                title="Fecha fin (opcional para feria judicial)"
                className="rounded-lg border border-[#D8D4C8] bg-white px-2.5 py-1.5 text-xs text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
              />
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Ej: Feria judicial de invierno"
                required
                className="rounded-lg border border-[#D8D4C8] bg-white px-2.5 py-1.5 text-xs text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none sm:col-span-1"
              />
              <select
                value={newScope}
                onChange={(e) => setNewScope(e.target.value)}
                className="rounded-lg border border-[#D8D4C8] bg-white px-2.5 py-1.5 text-xs text-[#1C1E1C] focus:border-[#3E5236] focus:outline-none"
              >
                <option value="judicial_recess">Feria judicial</option>
                <option value="provincial">Feriado provincial</option>
                <option value="custom">Asueto / Estudio</option>
              </select>
              <button
                type="submit"
                disabled={savingHoliday}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-[#3E5236] px-3 py-1.5 text-xs font-medium text-[#F7F6F2] transition-colors hover:bg-[#4B6341] cursor-pointer disabled:opacity-50"
              >
                {savingHoliday ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CalendarPlus className="h-3.5 w-3.5" />}
                <span>Agregar</span>
              </button>
            </form>
          )}

          {holidaysError && <p className="mb-2 text-xs text-red-700">{holidaysError}</p>}

          {holidaysLoading ? (
            <p className="text-xs text-[#4E544D]">Cargando feriados...</p>
          ) : (
            <div className="max-h-48 overflow-y-auto rounded-xl border border-[#E4E1D8]">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#F7F6F2] text-[#3B403A]">
                  <tr>
                    <th className="px-3 py-2 font-medium">Fecha</th>
                    <th className="px-3 py-2 font-medium">Motivo</th>
                    <th className="px-3 py-2 font-medium">Tipo</th>
                    {isAdmin && <th className="px-3 py-2 text-right font-medium">Acción</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#ECEAE2]">
                  {holidays.map((h) => (
                    <tr key={h.id} className="hover:bg-[#FCFBF9]">
                      <td className="px-3 py-2 font-mono text-[#3B403A]">{h.date}</td>
                      <td className="px-3 py-2 text-[#1C1E1C]">{h.name}</td>
                      <td className="px-3 py-2 text-[#4E544D]">{SCOPE_LABELS[h.scope] || h.scope}</td>
                      {isAdmin && (
                        <td className="px-3 py-2 text-right">
                          {!h.is_global && (
                            <button
                              type="button"
                              onClick={() => handleDeleteHoliday(h.id)}
                              className="inline-flex items-center text-red-700 hover:text-red-900 cursor-pointer"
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
    </section>
  );
}