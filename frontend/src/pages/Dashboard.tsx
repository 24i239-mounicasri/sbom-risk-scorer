import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { motion } from 'framer-motion';
import { 
  ShieldAlert, Layers, AlertCircle, 
  Activity, ArrowUpRight 
} from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts';
import { riskAPI, sbomAPI } from '../services/api';

export default function Dashboard() {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<any>(null);
  const [scans, setScans] = useState<any[]>([]);

  useEffect(() => {
    async function loadDashboard() {
      try {
        const summary = await riskAPI.getSummary();
        setData(summary);
        
        const scanList = await sbomAPI.listScans();
        setScans(scanList.slice(0, 5)); // show latest 5
      } catch (e) {
        console.error("Dashboard data load error:", e);
      } finally {
        setLoading(false);
      }
    }
    loadDashboard();
  }, []);

  if (loading) {
    return (
      <div className="p-8 space-y-6 bg-[#090d16] min-h-screen text-white">
        <div className="flex items-center justify-between">
          <div className="h-8 w-60 bg-gray-800 rounded animate-pulse"></div>
          <div className="h-10 w-32 bg-gray-800 rounded animate-pulse"></div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-32 bg-[#0d1527] border border-gray-800 rounded-xl animate-pulse"></div>
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="h-80 bg-[#0d1527] border border-gray-800 rounded-xl animate-pulse"></div>
          <div className="h-80 bg-[#0d1527] border border-gray-800 rounded-xl animate-pulse"></div>
        </div>
      </div>
    );
  }

  // Formatting chart records
  const severityChartData = data ? [
    { name: 'Critical', value: data.severity_distribution.Critical, fill: '#ef4444' },
    { name: 'High', value: data.severity_distribution.High, fill: '#f97316' },
    { name: 'Medium', value: data.severity_distribution.Medium, fill: '#f59e0b' },
    { name: 'Low', value: data.severity_distribution.Low, fill: '#10b981' }
  ] : [];

  const licenseChartData = data ? Object.entries(data.license_distribution).map(([name, val]) => ({
    name,
    value: val
  })).slice(0, 5) : [];

  const COLORS = ['#00f2fe', '#3b82f6', '#9b51e0', '#f43f5e', '#10b981'];

  // Overall Score Gauge indicator calculation
  const overallScore = data?.overall_enterprise_risk_score || 0;

  const getRiskColor = (score: number) => {
    if (score < 25) return '#10b981'; // Green
    if (score < 45) return '#f59e0b'; // Amber
    if (score < 65) return '#f97316'; // Orange
    return '#ef4444'; // Red
  };

  return (
    <div className="p-8 space-y-8 bg-[#090d16] min-h-screen text-white pb-16">
      {/* Top Console Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-extrabold tracking-tight text-white mb-2 flex items-center gap-2">
            <span className="text-transparent bg-clip-text bg-gradient-to-r from-[#4facfe] to-[#00f2fe] text-neon-glow">
              Enterprise SOC Controls
            </span>
          </h1>
          <p className="text-sm text-gray-400">
            Supply Chain Threat Assessment Platform Center
          </p>
        </div>
        <button
          onClick={() => navigate('/upload')}
          className="btn-cyber px-5 py-2.5 flex items-center gap-2 cursor-pointer text-sm"
        >
          <Activity className="w-4 h-4" />
          Scan New SBOM
        </button>
      </div>

      {/* KPI Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <motion.div 
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3 }}
          className="cyber-card p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs uppercase tracking-wider font-semibold text-gray-400">Scanned Products</span>
            <Layers className="w-5 h-5 text-[#00f2fe]" />
          </div>
          <div className="text-3xl font-bold">{data?.total_applications || 0}</div>
          <p className="text-xs text-gray-500 mt-2">Active corporate software profiles</p>
        </motion.div>

        <motion.div 
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.05 }}
          className="cyber-card p-5"
        >
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs uppercase tracking-wider font-semibold text-gray-400">Total Dependencies</span>
            <Activity className="w-5 h-5 text-[#3b82f6]" />
          </div>
          <div className="text-3xl font-bold">{data?.total_dependencies || 0}</div>
          <p className="text-xs text-gray-500 mt-2">
            {data?.direct_dependencies || 0} Direct · {data?.transitive_dependencies || 0} Transitive
          </p>
        </motion.div>

        <motion.div 
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.1 }}
          className="cyber-card p-5 border-l-2 border-l-red-500"
        >
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs uppercase tracking-wider font-semibold text-gray-400">Security Risks</span>
            <ShieldAlert className="w-5 h-5 text-red-500" />
          </div>
          <div className="text-3xl font-bold text-red-400">{data?.vulnerable_libraries || 0}</div>
          <p className="text-xs text-gray-500 mt-2">
            Packages with matched CVEs
          </p>
        </motion.div>

        <motion.div 
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.15 }}
          className="cyber-card p-5 border-l-2 border-l-amber-500"
        >
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs uppercase tracking-wider font-semibold text-gray-400">License Exposures</span>
            <AlertCircle className="w-5 h-5 text-[#f59e0b]" />
          </div>
          <div className="text-3xl font-bold text-amber-400">{data?.license_violations || 0}</div>
          <p className="text-xs text-gray-500 mt-2">GPL or legal policy conflicts</p>
        </motion.div>
      </div>

      {/* Main Charts & Gauge Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Risk score gauge */}
        <div className="cyber-card p-6 flex flex-col items-center justify-center text-center">
          <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6 self-start">
            Corporate Security Status
          </h3>
          
          <div className="relative w-40 h-40 flex items-center justify-center">
            {/* SVG Ring Gauge */}
            <svg className="w-full h-full transform -rotate-90">
              <circle
                cx="80"
                cy="80"
                r="60"
                className="stroke-gray-800"
                strokeWidth="10"
                fill="transparent"
              />
              <circle
                cx="80"
                cy="80"
                r="60"
                stroke={getRiskColor(overallScore)}
                strokeWidth="10"
                fill="transparent"
                strokeDasharray="376.8"
                strokeDashoffset={376.8 - (overallScore / 100) * 376.8}
                strokeLinecap="round"
                className="transition-all duration-1000 ease-out"
                style={{ filter: `drop-shadow(0 0 6px ${getRiskColor(overallScore)})` }}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-4xl font-extrabold tracking-tight">{overallScore}</span>
              <span className="text-xs uppercase text-gray-500 font-bold mt-1">Risk index</span>
            </div>
          </div>

          <div className="mt-6 space-y-1">
            <div className="text-base font-bold text-white uppercase">
              {overallScore < 25 ? 'Secured Status' : overallScore < 50 ? 'Moderate Alert' : 'Critical Threat Warning'}
            </div>
            <p className="text-xs text-gray-505 max-w-xs mx-auto mt-2">
              Composite weighting index reflecting package CVE severities, outdated libraries, and unmaintained repositories.
            </p>
          </div>
        </div>

        {/* Severities distribution Chart & License Pie Chart */}
        <div className="cyber-card p-6 col-span-1 lg:col-span-2 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <h3 className="text-xs font-semibold tracking-wider uppercase text-gray-400 mb-4">
              CVE Severity Layout
            </h3>
            <div className="h-48">
              {data?.vulnerable_libraries > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityChartData} margin={{ top: 10, right: 10, left: -30, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#112240" />
                    <XAxis dataKey="name" stroke="#9ca3af" fontSize={9} />
                    <YAxis stroke="#9ca3af" fontSize={9} />
                    <Tooltip 
                      contentStyle={{ backgroundColor: '#0d1527', borderColor: '#1e3a8a', color: '#fff', fontSize: '10px' }} 
                      itemStyle={{ color: '#00f2fe' }}
                    />
                    <Bar dataKey="value" fill="#ef4444" radius={[3, 3, 0, 0]}>
                      {severityChartData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center border border-dashed border-gray-800 rounded-lg text-gray-500 text-[10px]">
                  No active CVE vulnerabilities found.
                </div>
              )}
            </div>
          </div>

          <div>
            <h3 className="text-xs font-semibold tracking-wider uppercase text-gray-400 mb-4">
              Licenses Breakdowns
            </h3>
            <div className="h-48">
              {licenseChartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={licenseChartData}
                      cx="55%"
                      cy="50%"
                      innerRadius={35}
                      outerRadius={55}
                      paddingAngle={3}
                      dataKey="value"
                    >
                      {licenseChartData.map((_, index) => (
                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip 
                      contentStyle={{ backgroundColor: '#0d1527', borderColor: '#1e3a8a', color: '#fff', fontSize: '10px' }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center border border-dashed border-gray-800 rounded-lg text-gray-500 text-[10px]">
                  No license stats profile found.
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* App Rankings leaderboard & Heatmaps */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Applications ranking leaderboard */}
        <div className="cyber-card p-6">
          <div className="flex items-center justify-between mb-6">
            <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400">
              Applications Exposure Catalog
            </h3>
            <span className="text-xs text-gray-500">Sorted by Composite risk</span>
          </div>
          <div className="space-y-4">
            {data?.application_ranking.map((app: any, idx: number) => (
              <div 
                key={app.id} 
                onClick={() => navigate(`/applications/${app.id}`)}
                className="flex items-center justify-between p-3 bg-[#111e35]/30 hover:bg-[#111e35]/70 rounded-lg border border-gray-800/40 cursor-pointer transition-all hover:border-[#00f2fe]/20 group"
              >
                <div className="flex items-center gap-3">
                  <div className="w-8 h-8 rounded bg-[#16223f] border border-gray-800 flex items-center justify-center font-bold text-xs text-[#00f2fe]">
                    #{idx + 1}
                  </div>
                  <div>
                    <div className="font-bold text-sm text-gray-200 group-hover:text-white transition-colors">
                      {app.name}
                    </div>
                    <div className="text-xs text-gray-500 flex items-center gap-2 mt-0.5">
                      <span>Dept: {app.department || 'General'}</span>
                      <span>·</span>
                      <span className="text-xs uppercase font-semibold text-gray-400">
                        Criticality: {app.criticality}
                      </span>
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="font-extrabold text-sm" style={{ color: getRiskColor(app.risk_score) }}>
                    {app.risk_score}
                  </div>
                  <span className="text-[10px] uppercase font-bold text-gray-400">
                    {app.category}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Heatmap Grid */}
        <div className="cyber-card p-6">
          <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6">
            Department Exposure Heatmap
          </h3>
          <div className="grid grid-cols-2 gap-4">
            {data?.heatmap_grid.map((cell: any) => (
              <div 
                key={cell.department}
                className="p-4 bg-[#111e35]/30 border border-gray-800/50 rounded-lg flex flex-col justify-between"
                style={{ 
                  boxShadow: `inset 0 0 10px ${getRiskColor(cell.average_risk_score)}1a`,
                  borderColor: `${getRiskColor(cell.average_risk_score)}20` 
                }}
              >
                <div>
                  <div className="font-bold text-sm text-white mb-1">{cell.department}</div>
                  <div className="text-xs text-gray-500">{cell.applications_count} active projects</div>
                </div>
                <div className="flex items-center justify-between mt-4 border-t border-gray-800/40 pt-2">
                  <span className="text-xs text-gray-400 font-semibold">{cell.risk_level}</span>
                  <span className="text-sm font-bold" style={{ color: getRiskColor(cell.average_risk_score) }}>
                    {cell.average_risk_score} avg
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Latest activities list and scan logs */}
      <div className="cyber-card p-6">
        <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6">
          Latest Security Scan Audits
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400 uppercase text-[10px] font-bold tracking-wider">
                <th className="pb-3">SBOM File</th>
                <th className="pb-3">Format</th>
                <th className="pb-3">Date</th>
                <th className="pb-3">Scan status</th>
                <th className="pb-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800/50">
              {scans.map((s: any) => (
                <tr key={s.id} className="hover:bg-[#111d35]/10">
                  <td className="py-3 font-semibold text-gray-200">{s.filename}</td>
                  <td className="py-3 text-gray-400">{s.format}</td>
                  <td className="py-3 text-gray-500">{new Date(s.created_at).toLocaleDateString()}</td>
                  <td className="py-3">
                    <span className={`inline-flex px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                      s.status === 'Completed' ? 'bg-emerald-950/60 border border-emerald-500/50 text-emerald-400' :
                      s.status === 'Scanning' ? 'bg-blue-950/60 border border-blue-500/50 text-blue-400 animate-pulse' :
                      'bg-red-950/60 border border-red-500/50 text-red-400'
                    }`}>
                      {s.status}
                    </span>
                  </td>
                  <td className="py-3 text-right">
                    <button 
                      onClick={() => navigate(`/applications/${s.application_id}`)}
                      className="text-[#00f2fe] hover:text-[#00f2fe]/80 flex items-center gap-1 ml-auto text-xs font-semibold cursor-pointer"
                    >
                      Audit
                      <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {scans.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-gray-500 text-xs">
                    No SBOM upload history records detected.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
