const API_URL = 'http://127.0.0.1:8080';

async function request(path, { method = 'GET', token, body, headers = {} } = {}) {
  const finalHeaders = { ...headers };
  if (token) finalHeaders['Authorization'] = `Bearer ${token}`;

  const res = await fetch(`${API_URL}${path}`, {
    method,
    headers: finalHeaders,
    body,
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }

  if (!res.ok) {
    const error = new Error(data?.error || `Error HTTP ${res.status}`);
    error.status = res.status;
    error.data = data;
    throw error;
  }
  return data;
}

export const api = {
  login: (email, password) =>
    request('/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    }),

  acceptInvite: ({ token, password }) =>
    request('/auth/accept-invite', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, password }),
    }),

  getInvitations: (token) => request('/team/invitations', { token }),

  createInvitation: (token, { email, role }) =>
    request('/team/invitations', {
      method: 'POST',
      token,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, role }),
    }),

  getCases: (token) => request('/cases', { token }),

  createCase: (token, { title, reference_code }) =>
    request('/cases', {
      method: 'POST',
      token,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, reference_code }),
    }),

  getDocuments: (token, caseId) => request(`/cases/${caseId}/documents`, { token }),

  uploadDocument: (token, caseId, file) =>
    request(`/cases/${caseId}/documents`, {
      method: 'POST',
      token,
      headers: {
        'Content-Type': file.type || 'application/octet-stream',
        'X-Filename': file.name,
      },
      body: file,
    }),

  downloadDocument: async (token, docId, filename) => {
    const res = await fetch(`${API_URL}/documents/${docId}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || `Error HTTP ${res.status}`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },

  getDeadlines: (token) => request('/deadlines', { token }),

  createDeadline: (token, caseId, { title, due_at }) =>
    request(`/cases/${caseId}/deadlines`, {
      method: 'POST',
      token,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title, due_at }),
    }),

  completeDeadline: (token, deadlineId) =>
    request(`/deadlines/${deadlineId}/complete`, {
      method: 'PATCH',
      token,
    }),

  dispatchAlerts: (token, hours = 48) =>
    request('/deadlines/dispatch-alerts', {
      method: 'POST',
      token,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hours }),
    }),

  verifyAudit: async (token) => {
    const res = await fetch(`${API_URL}/audit/verify`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 200 || res.status === 409) {
      return { status: res.status, ...data };
    }
    const error = new Error(data?.error || `Error HTTP ${res.status}`);
    error.status = res.status;
    throw error;
  },
};

export async function requestAllowedDomains(token) {
  const res = await request(`${API_URL}/admin/allowed-domains`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "No se pudieron cargar los dominios");
  return data.domains || [];
}

export async function addAllowedDomain(token, domain) {
  const res = await request(`${API_URL}/admin/allowed-domains`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ domain }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "No se pudo agregar el dominio");
  return data.domains || [];
}

export async function removeAllowedDomain(token, domain) {
  const res = await request(
    `${API_URL}/admin/allowed-domains?domain=${encodeURIComponent(domain)}`,
    {
      method: "DELETE",
      headers: { Authorization: `Bearer ${token}` },
    }
  );
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "No se pudo quitar el dominio");
  return data.domains || [];
}