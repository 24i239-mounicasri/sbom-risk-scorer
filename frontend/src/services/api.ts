import axios from 'axios';

// Base URL is relative to the current host because we use Vite proxies to avoid CORS
const API = axios.create({
  baseURL: '/api',
  headers: {
    'Content-Type': 'application/json',
  },
});

// Setup JWT headers interceptor
API.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token');
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Decodes payload metadata from JWT
export function decodeToken(token: string): any {
  try {
    const base64Url = token.split('.')[1];
    const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
    const jsonPayload = decodeURIComponent(
      window
        .atob(base64)
        .split('')
        .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
    return JSON.parse(jsonPayload);
  } catch (e) {
    return null;
  }
}

export const authAPI = {
  login: async (username: string, password: string) => {
    // We support standard FormData login or JSON body.
    // Standard OAuth2 uses form-data.
    const params = new URLSearchParams();
    params.append('username', username);
    params.append('password', password);
    
    const res = await axios.post('/api/auth/login', params, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
    
    if (res.data.access_token) {
      localStorage.setItem('token', res.data.access_token);
      localStorage.setItem('user', JSON.stringify(res.data.user));
    }
    return res.data;
  },
  register: async (credentials: any) => {
    const res = await API.post('/auth/register', credentials);
    return res.data;
  },
  current: async () => {
    const res = await API.get('/auth/me');
    return res.data;
  },
  logout: () => {
    localStorage.removeItem('token');
    localStorage.removeItem('user');
  },
  getUser: () => {
    const userStr = localStorage.getItem('user');
    return userStr ? JSON.parse(userStr) : null;
  },
  isAuthenticated: () => {
    return !!localStorage.getItem('token');
  }
};

export const applicationsAPI = {
  list: async () => {
    const res = await API.get('/applications');
    return res.data;
  },
  create: async (data: any) => {
    const res = await API.post('/applications', data);
    return res.data;
  },
  delete: async (id: number) => {
    const res = await API.delete(`/applications/${id}`);
    return res.data;
  },
  getTrends: async (id: number) => {
    const res = await API.get(`/applications/${id}/trends`);
    return res.data;
  }
};

export const sbomAPI = {
  upload: async (appId: number | null, companyName: string | null, file: File) => {
    const formData = new FormData();
    if (appId !== null) formData.append('application_id', appId.toString());
    if (companyName) formData.append('company_name', companyName);
    formData.append('file', file);

    const res = await API.post('/sbom/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return res.data;
  },
  listScans: async (appId?: number) => {
    const path = appId ? `/sbom/scans?application_id=${appId}` : '/sbom/scans';
    const res = await API.get(path);
    return res.data;
  },
  getScan: async (id: number) => {
    const res = await API.get(`/sbom/scans/${id}`);
    return res.data;
  },
  compare: async (sbomAId: number, sbomBId: number) => {
    const res = await API.post('/sbom/compare', { sbom_a_id: sbomAId, sbom_b_id: sbomBId });
    return res.data;
  }
};

export const graphAPI = {
  getGraph: async (appId: number) => {
    const res = await API.get(`/graph/applications/${appId}`);
    return res.data;
  }
};

export const riskAPI = {
  getRisk: async (appId: number) => {
    const res = await API.get(`/risk/applications/${appId}`);
    return res.data;
  },
  simulate: async (appId: number, pkgId: number, version: string) => {
    const res = await API.post('/risk/simulate', {
      application_id: appId,
      package_id: pkgId,
      target_version: version
    });
    return res.data;
  },
  blastRadius: async (packageName: string) => {
    const res = await API.get(`/risk/blast-radius?package=${encodeURIComponent(packageName)}`);
    return res.data;
  },
  getCompliance: async (appId: number) => {
    const res = await API.get(`/risk/compliance/${appId}`);
    return res.data;
  },
  getSummary: async () => {
    const res = await API.get('/risk/dashboard-summary');
    return res.data;
  }
};

export const notificationsAPI = {
  list: async () => {
    const res = await API.get('/notifications');
    return res.data;
  },
  markRead: async (id: number) => {
    const res = await API.patch(`/notifications/${id}/read`);
    return res.data;
  }
};

export default API;
