import React, { useEffect, useState } from 'react';
import { BrowserRouter, Routes, Route, Link, useNavigate, useLocation } from 'react-router-dom';
import { 
  ShieldAlert, LayoutDashboard, Database, Bell, 
  LogOut, ChevronLeft, Terminal 
} from 'lucide-react';

// Pages
import Dashboard from './pages/Dashboard';
import UploadSBOM from './pages/UploadSBOM';
import Login from './pages/Login';
import ApplicationDetail from './pages/ApplicationDetail';
import GraphViewer from './pages/GraphViewer';
import WhatIfSimulator from './pages/WhatIfSimulator';
import CompareSBOMs from './pages/CompareSBOMs';
import ComplianceDashboard from './pages/ComplianceDashboard';

import { authAPI, notificationsAPI, applicationsAPI } from './services/api';

// Route Protector checks auth session keys
function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate();
  const location = useLocation();
  const isAuthenticated = authAPI.isAuthenticated();

  useEffect(() => {
    if (!isAuthenticated) {
      navigate('/login', { state: { from: location } });
    }
  }, [isAuthenticated, navigate, location]);

  return isAuthenticated ? <>{children}</> : null;
}

function MainLayout({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate();
  const location = useLocation();
  
  const [collapsed, setCollapsed] = useState(false);
  const [user, setUser] = useState<any>(null);
  const [apps, setApps] = useState<any[]>([]);
  
  // Warnings
  const [alerts, setAlerts] = useState<any[]>([]);
  const [showAlertsMenu, setShowAlertsMenu] = useState(false);

  useEffect(() => {
    setUser(authAPI.getUser());
    
    async function loadConfig() {
      try {
        const appsList = await applicationsAPI.list();
        setApps(appsList);
        
        const alertList = await notificationsAPI.list();
        setAlerts(alertList);
      } catch (e) {
        console.error("Layout dashboard loading config failed: ", e);
      }
    }
    
    if (authAPI.isAuthenticated()) {
      loadConfig();
    }
  }, [location]);

  const handleLogout = () => {
    authAPI.logout();
    navigate('/login');
  };

  const getUnreadAlerts = () => alerts.filter((a) => !a.read);

  const markAlertAsRead = async (id: number) => {
    try {
      await notificationsAPI.markRead(id);
      setAlerts((prev) => prev.map((a) => a.id === id ? { ...a, read: true } : a));
    } catch (e) {
      console.error(e);
    }
  };

  const isActive = (path: string) => location.pathname === path;

  return (
    <div className="flex h-screen bg-[#090d16] text-white">
      {/* Sidebar Navigation */}
      <div 
        className={`bg-[#0d1527] border-r border-[#00f2fe]/10 flex flex-col justify-between transition-all duration-300 ${
          collapsed ? 'w-16' : 'w-64'
        }`}
      >
        <div>
          {/* Sidebar Top Logo */}
          <div className="p-4 border-b border-gray-800 flex items-center justify-between">
            {!collapsed && (
              <Link to="/" className="flex items-center gap-2 font-black tracking-wider text-sm select-none">
                <ShieldAlert className="w-5 h-5 text-[#00f2fe]" />
                <span className="text-transparent bg-clip-text bg-gradient-to-r from-white to-[#00f2fe]">
                  CHAIN GUARD
                </span>
              </Link>
            )}
            {collapsed && <ShieldAlert className="w-6 h-6 text-[#00f2fe] mx-auto scale-110" />}

            {!collapsed && (
              <button 
                onClick={() => setCollapsed(true)}
                className="text-gray-500 hover:text-white cursor-pointer"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
            )}
          </div>

          {/* Sidebar Nav Items */}
          <nav className="p-3 space-y-1">
            <Link 
              to="/" 
              className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-bold uppercase transition-all ${
                isActive('/') ? 'bg-[#00f2fe]/10 text-[#00f2fe] border border-[#00f2fe]/15' : 'text-gray-400 hover:bg-[#111e35] hover:text-white'
              }`}
            >
              <LayoutDashboard className="w-4 h-4 shrink-0" />
              {!collapsed && <span>SOC Core Console</span>}
            </Link>

            <Link 
              to="/upload" 
              className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-bold uppercase transition-all ${
                isActive('/upload') ? 'bg-[#00f2fe]/10 text-[#00f2fe] border border-[#00f2fe]/15' : 'text-gray-400 hover:bg-[#111e35] hover:text-white'
              }`}
            >
              <Database className="w-4 h-4 shrink-0" />
              {!collapsed && <span>SBOM Ingestion</span>}
            </Link>
          </nav>

          {/* Sidebar Applications Sublist Section */}
          {!collapsed && apps.length > 0 && (
            <div className="px-6 py-4 border-t border-gray-800/40">
              <span className="text-[10px] uppercase font-bold text-gray-500 tracking-wider">Scanned Profiles</span>
              <div className="mt-3 space-y-2 max-h-48 overflow-y-auto">
                {apps.map((app) => (
                  <Link 
                    key={app.id} 
                    to={`/applications/${app.id}`}
                    className={`block text-xs font-semibold truncate hover:text-[#00f2fe] ${
                      location.pathname.startsWith(`/applications/${app.id}`) ? 'text-[#00f2fe]' : 'text-gray-400'
                    }`}
                  >
                    {app.name}
                  </Link>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Sidebar Footer User controls */}
        <div className="border-t border-gray-800 p-3 space-y-2">
          {collapsed ? (
            <button
              onClick={handleLogout}
              className="w-full flex items-center justify-center p-2 rounded-lg text-gray-500 hover:text-red-400 cursor-pointer"
            >
              <LogOut className="w-5 h-5" />
            </button>
          ) : (
            <>
              {/* User ID card info */}
              <div className="flex items-center gap-2.5 p-2 bg-[#111e35]/30 rounded-lg border border-gray-800/60">
                <div className="w-8 h-8 rounded-full bg-slate-800 border border-gray-700 flex items-center justify-center font-bold text-[#00f2fe]">
                  {user?.username ? user.username[0].toUpperCase() : 'U'}
                </div>
                <div className="min-w-0">
                  <div className="font-bold text-xs truncate max-w-[120px] text-gray-250">{user?.username}</div>
                  <div className="text-[9px] uppercase font-bold text-gray-500 truncate max-w-[125px]">{user?.role}</div>
                </div>
              </div>

              <button
                onClick={handleLogout}
                className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-bold text-gray-400 hover:bg-[#1f1622] hover:text-red-400 transition-colors cursor-pointer border border-transparent hover:border-red-950"
              >
                <LogOut className="w-4 h-4" />
                <span>Exit Session</span>
              </button>

              <button 
                onClick={() => setCollapsed(true)} 
                className="w-full text-center text-gray-500 hover:text-white py-1 block text-[10px] cursor-pointer"
              >
                Collapse &larr;
              </button>
            </>
          )}
          {collapsed && (
            <button 
              onClick={() => setCollapsed(false)}
              className="w-full text-center text-gray-505 hover:text-white py-1 block text-xs cursor-pointer"
            >
              &rarr;
            </button>
          )}
        </div>
      </div>

      {/* Main Viewport Content grid */}
      <div className="flex-1 flex flex-col min-h-0 bg-[#090d16] overflow-hidden">
        {/* Top Navbar */}
        <header className="h-16 border-b border-[#00f2fe]/10 bg-[#0d1527] px-8 flex items-center justify-between shrink-0 z-20">
          <div className="font-bold text-sm tracking-tight text-gray-400">
            {location.pathname === '/' ? 'COMMAND RADAR CONSOLE' : 'PRODUCT THREAT SCANNER'}
          </div>

          <div className="flex items-center gap-4">
            {/* Real-time warnings system notification bell */}
            <div className="relative">
              <button
                onClick={() => setShowAlertsMenu(!showAlertsMenu)}
                className="p-2 text-gray-400 hover:text-white rounded-lg relative cursor-pointer border border-transparent hover:border-gray-800"
              >
                <Bell className="w-5 h-5" />
                {getUnreadAlerts().length > 0 && (
                  <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-red-500 animate-ping"></span>
                )}
              </button>

              {showAlertsMenu && (
                <div className="absolute right-0 mt-3 w-80 bg-[#0d1527] border border-[#00f2fe]/20 rounded-xl shadow-2xl overflow-hidden z-50">
                  <div className="p-3 border-b border-gray-850 flex items-center justify-between">
                    <span className="text-[10px] font-black uppercase text-gray-500 tracking-wider">
                      SecOps Warnings Alert Log
                    </span>
                    <span className="text-[9px] uppercase font-bold text-red-400">
                      {getUnreadAlerts().length} New
                    </span>
                  </div>

                  <div className="max-h-72 overflow-y-auto divide-y divide-gray-800/40">
                    {alerts.map((a) => (
                      <div 
                        key={a.id} 
                        onClick={() => markAlertAsRead(a.id)}
                        className={`p-3 text-xs leading-normal hover:bg-[#111e35]/30 cursor-pointer ${
                          !a.read ? 'bg-[#1e131d]/20 border-l-2 border-l-red-500' : 'bg-slate-900/10'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-1 mb-1">
                          <span className={`text-[9px] uppercase font-extrabold ${
                            a.severity === 'critical' ? 'text-red-400' : a.severity === 'warning' ? 'text-amber-500' : 'text-blue-400'
                          }`}>
                            {a.severity} alert
                          </span>
                          <span className="text-[9px] text-gray-600">
                            {new Date(a.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                        </div>
                        <p className="text-gray-300 leading-relaxed font-sans">{a.message}</p>
                      </div>
                    ))}
                    {alerts.length === 0 && (
                      <div className="py-8 text-center text-gray-500 text-xs">
                        No vulnerability alerts currently filed.
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
            
            <div className="h-6 w-px bg-gray-800"></div>

            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-emerald-450" />
              <span className="text-xs font-bold text-emerald-400 font-mono tracking-widest uppercase">
                Node Connected
              </span>
            </div>
          </div>
        </header>

        {/* View Page contents */}
        <main className="flex-1 overflow-y-auto relative min-h-0 bg-[#090d16] cyber-grid-bg">
          {children}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const [_authSuccessVal, setAuthSuccessVal] = useState(0);

  const handleSuccess = () => {
    setAuthSuccessVal(prev => prev + 1);
  };

  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login onAuthSuccess={handleSuccess} />} />
        
        <Route 
          path="/*" 
          element={
            <ProtectedRoute>
              <MainLayout>
                <Routes>
                  <Route path="/" element={<Dashboard />} />
                  <Route path="/upload" element={<UploadSBOM />} />
                  <Route path="/applications/:id" element={<ApplicationDetail />} />
                  <Route path="/applications/:id/graph" element={<GraphViewer />} />
                  <Route path="/applications/:id/simulate" element={<WhatIfSimulator />} />
                  <Route path="/applications/:id/compare" element={<CompareSBOMs />} />
                  <Route path="/applications/:id/compliance" element={<ComplianceDashboard />} />
                </Routes>
              </MainLayout>
            </ProtectedRoute>
          }
        />
      </Routes>
    </BrowserRouter>
  );
}

// Typo fix for closing ProtectedRoute element inside route tags:
// Replace ProtectedSession with ProtectedRoute
