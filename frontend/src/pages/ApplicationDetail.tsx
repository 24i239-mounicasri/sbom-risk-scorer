import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { 
  AlertTriangle, Play, TrendingUp, Download, Eye, Award, GitCompare
} from 'lucide-react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { sbomAPI, riskAPI, applicationsAPI } from '../services/api';

export default function ApplicationDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const appId = id ? parseInt(id) : null;

  const [loading, setLoading] = useState(true);
  const [app, setApp] = useState<any>(null);
  const [risk, setRisk] = useState<any>(null);
  const [trends, setTrends] = useState<any[]>([]);
  const [scan, setScan] = useState<any>(null);
  const [activeTab, setActiveTab] = useState<'recs' | 'vulns' | 'licenses' | 'maint'>('recs');

  useEffect(() => {
    async function loadAppDetails() {
      if (!appId) return;
      setLoading(true);
      try {
        const appList = await applicationsAPI.list();
        const appInfo = appList.find((a: any) => a.id === appId);
        setApp(appInfo);

        // Fetch latest risk score
        const riskData = await riskAPI.getRisk(appId);
        setRisk(riskData);

        // Fetch trends
        const trendsData = await applicationsAPI.getTrends(appId);
        setTrends(trendsData);

        // Fetch completed SBOM scan details
        const scans = await sbomAPI.listScans(appId);
        const completedScan = scans.find((s: any) => s.status === 'Completed');
        if (completedScan) {
          const scanDetails = await sbomAPI.getScan(completedScan.id);
          setScan(scanDetails);
        }
      } catch (e) {
        console.error("Failed to load application details:", e);
      } finally {
        setLoading(false);
      }
    }
    loadAppDetails();
  }, [appId]);

  if (loading) {
    return (
      <div className="p-8 space-y-6 bg-[#090d16] min-h-screen text-white animate-pulse">
        <div className="h-8 w-40 bg-gray-800 rounded"></div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="h-48 bg-[#0d1527] rounded-xl lg:col-span-1"></div>
          <div className="h-48 bg-[#0d1527] rounded-xl lg:col-span-2"></div>
        </div>
        <div className="h-96 bg-[#0d1527] rounded-xl"></div>
      </div>
    );
  }

  if (!app) {
    return (
      <div className="p-8 text-center bg-[#090d16] min-h-screen text-white flex flex-col justify-center items-center">
        <AlertTriangle className="w-12 h-12 text-[#ef4444] mb-4" />
        <h2 className="text-xl font-bold">App profile not found</h2>
        <button onClick={() => navigate('/')} className="btn-cyber px-4 py-2 mt-4 text-xs cursor-pointer">
          Return to Dashboard
        </button>
      </div>
    );
  }

  const getRiskColor = (score: number) => {
    if (score < 25) return 'text-emerald-400';
    if (score < 45) return 'text-amber-400';
    if (score < 65) return 'text-orange-400';
    return 'text-red-400';
  };

  const currentScore = risk?.composite_score || 0;

  const handleHTMLDownload = async () => {
  if (!scan) return;

  const token = localStorage.getItem("token");

  const response = await fetch(`/api/reports/html/${scan.id}`, {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  const html = await response.text();

  const blob = new Blob([html], {
    type: "text/html",
  });

  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = `sbom_report_${scan.id}.html`;

  document.body.appendChild(link);
  link.click();

  link.remove();
};


const handleCSVDownload = async () => {
  if (!scan) return;

  const token = localStorage.getItem("token");

  const response = await fetch(`/api/reports/csv/${scan.id}`, {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  const blob = await response.blob();

  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = `sbom_audit_report_${scan.id}.csv`;

  document.body.appendChild(link);
  link.click();

  link.remove();
};

  return (
    <div className="p-8 space-y-8 bg-[#090d16] min-h-screen text-white pb-16">
      {/* Breadcrumb Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <button 
            onClick={() => navigate('/')}
            className="text-xs text-gray-500 hover:text-[#00f2fe] font-semibold cursor-pointer mb-2 block"
          >
            &larr; Back to Enterprise SOC Controls
          </button>
          <h1 className="text-3xl font-extrabold tracking-tight text-white mb-1">
            {app.name}
          </h1>
          <div className="flex flex-wrap items-center gap-3 text-xs text-gray-500">
            <span>Criticality: <b className="text-gray-400 font-bold">{app.business_criticality}</b></span>
            <span>·</span>
            <span>Department: <b className="text-gray-400 font-bold">{app.department}</b></span>
            <span>·</span>
            <span>Project: <b className="text-gray-400 font-bold">{app.project}</b></span>
          </div>
        </div>

        {/* Action button triggers link routing */}
        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={() => navigate(`/applications/${app.id}/graph`)}
            className="px-4 py-2 border border-slate-800 rounded-lg hover:border-slate-700 bg-slate-900/60 hover:text-[#00f2fe] text-xs font-semibold cursor-pointer flex items-center gap-1.5"
          >
            <Eye className="w-4 h-4" />
            Topology Map
          </button>
          
          <button
            onClick={() => navigate(`/applications/${app.id}/simulate`)}
            className="px-4 py-2 border border-slate-800 rounded-lg hover:border-slate-700 bg-slate-900/60 hover:text-[#00f2fe] text-xs font-semibold cursor-pointer flex items-center gap-1.5"
          >
            <Play className="w-4 h-4" />
            Sandbox Simulator
          </button>

          <button
            onClick={() => navigate(`/applications/${app.id}/compare`)}
            className="px-4 py-2 border border-slate-800 rounded-lg hover:border-slate-700 bg-slate-900/60 hover:text-[#00f2fe] text-xs font-semibold cursor-pointer flex items-center gap-1.5"
          >
            <GitCompare className="w-4 h-4" />
            Compare Scans
          </button>

          <button
            onClick={() => navigate(`/applications/${app.id}/compliance`)}
            className="px-4 py-2 border border-slate-800 rounded-lg hover:border-slate-700 bg-slate-900/60 hover:text-[#00f2fe] text-xs font-semibold cursor-pointer flex items-center gap-1.5"
          >
            <Award className="w-4 h-4" />
            Compliance Checklist
          </button>
        </div>
      </div>

      {/* Overview Cards Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Risk summary card */}
        <div className="cyber-card p-6 flex flex-col justify-between relative overflow-hidden">
          <div className="absolute -top-10 -left-10 w-24 h-24 bg-[#00f2fe]/10 rounded-full blur-3xl pointer-events-none"></div>
          <div>
            <span className="text-[10px] uppercase font-bold text-gray-500 tracking-wider">Composite System Risk</span>
            <div className={`text-5xl font-extrabold my-4 ${getRiskColor(currentScore)}`}>
              {currentScore} <span className="text-sm font-semibold text-gray-500 font-mono">/100</span>
            </div>
            <span className="text-xs uppercase font-bold text-gray-400 bg-slate-850 px-2 py-0.5 rounded border border-gray-800">
              {risk?.category || 'Safe'}
            </span>
          </div>

          <div className="mt-6 pt-4 border-t border-gray-800/40 text-xs text-gray-505 space-y-1">
            <div className="font-semibold text-gray-450 uppercase text-[9px] tracking-wider mb-2">AI Risk prediction model</div>
            <div className="flex justify-between">
              <span>Risk Classification:</span>
              <span className="font-bold text-gray-250">{risk?.predicted_category}</span>
            </div>
            <div className="flex justify-between">
              <span>Confidence match:</span>
              <span className="font-bold text-gray-250">{(risk?.prediction_confidence * 100).toFixed(0)}%</span>
            </div>
          </div>
        </div>

        {/* Recharts trendlines visualizer */}
        <div className="cyber-card p-6 lg:col-span-2">
          <h3 className="text-xs uppercase font-extrabold tracking-wider text-gray-400 mb-6 flex items-center gap-1">
            <TrendingUp className="w-4 h-4 text-[#00f2fe]" />
            Historical Risk Progression
          </h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#112240" />
                <XAxis dataKey="date" stroke="#9ca3af" fontSize={10} />
                <YAxis stroke="#9ca3af" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#0d1527', borderColor: '#1e3a8a', color: '#fff' }} />
                <Line type="monotone" dataKey="composite_score" stroke="#00f2fe" strokeWidth={2} dot={{ fill: '#00f2fe' }} activeDot={{ r: 6 }} />
                <Line type="monotone" dataKey="vulnerability_score" stroke="#ef4444" strokeWidth={1} strokeDasharray="3 3" dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Tabs navigation panel: Recs, Vulns, Licenses, Maint */}
      <div className="cyber-card p-6">
        {/* Reports Download list & export */}
        <div className="flex flex-col md:flex-row md:items-center justify-between pb-6 border-b border-gray-800 gap-4 mb-6">
          <div className="flex items-center gap-2">
            {['recs', 'vulns', 'licenses', 'maint'].map((tab) => (
              <button
                key={tab}
                onClick={() => setActiveTab(tab as any)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer capitalize transition-all ${
                  activeTab === tab 
                    ? 'bg-[#00f2fe]/10 border border-[#00f2fe]/20 text-[#00f2fe]' 
                    : 'text-gray-400 hover:text-white'
                }`}
              >
                {tab === 'recs' ? 'Remediations' : tab === 'vulns' ? 'CVE Vulns' : tab === 'licenses' ? 'License Violations' : 'Abandoned Libs'}
              </button>
            ))}
          </div>

          <div className="flex gap-2">
            <button
              onClick={handleHTMLDownload}
              disabled={!scan}
              className="text-xs bg-slate-900 border border-slate-800 hover:border-slate-700 px-3 py-1.5 rounded flex items-center gap-1 text-gray-300 font-semibold cursor-pointer disabled:opacity-40"
            >
              <Download className="w-3.5 h-3.5" />
              Download executive HTML
            </button>
            <button
              onClick={handleCSVDownload}
              disabled={!scan}
              className="text-xs bg-slate-900 border border-slate-800 hover:border-slate-700 px-3 py-1.5 rounded flex items-center gap-1 text-gray-300 font-semibold cursor-pointer disabled:opacity-40"
            >
              <Download className="w-3.5 h-3.5" />
              Export CSV Inventory
            </button>
          </div>
        </div>

        {/* Tab contents viewport */}
        <div className="min-h-80">
          {!scan ? (
            <div className="text-center py-16 text-gray-500 text-xs">
              Waiting for scanning file results to complete...
            </div>
          ) : (
            <>
              {activeTab === 'recs' && (
                <div className="space-y-4">
                  <div className="text-xs text-gray-400 mb-4">
                    Prioritized action items generated from package analyses.
                  </div>
                  {scan.recommendations?.map((r: any) => (
                    <div 
                      key={r.id}
                      className="p-4 bg-[#111e35]/30 border border-gray-800 rounded-xl flex items-start justify-between gap-4"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center gap-2">
                          <span className={`inline-flex px-1.5 py-0.5 rounded text-[8px] font-extrabold uppercase border ${
                            r.priority === 'Critical' ? 'bg-red-950/20 border-red-950 text-red-400' :
                            r.priority === 'High' ? 'bg-orange-950/20 border-orange-950 text-orange-400' :
                            'bg-amber-950/25 border-amber-950 text-amber-400'
                          }`}>
                            {r.priority} Priority
                          </span>
                          <span className="text-xs font-bold text-gray-200">{r.action}</span>
                        </div>
                        <p className="text-xs text-gray-400 font-sans leading-relaxed">
                          {r.description}
                        </p>
                      </div>
                      <div className="text-right shrink-0">
                        <div className="text-[10px] text-gray-500 uppercase font-bold">Remediation action</div>
                        <div className="text-xs font-semibold text-emerald-400 mt-1">
                          Swap {r.current_val} &rarr; {r.recommended_val}
                        </div>
                      </div>
                    </div>
                  ))}
                  {(!scan.recommendations || scan.recommendations.length === 0) && (
                    <div className="text-center py-12 text-gray-500 text-xs">
                      No remediation recommended. The software components are in clean status parameters.
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'vulns' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-gray-800 text-gray-400 uppercase text-[9px] font-bold tracking-wider">
                        <th className="pb-3">CVE ID</th>
                        <th className="pb-3">Target library</th>
                        <th className="pb-3">Severity</th>
                        <th className="pb-3 font-mono">CVSS Score</th>
                        <th className="pb-3">exploit details</th>
                        <th className="pb-3 text-right">Fix recommendations</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-800/40">
                      {scan.packages?.flatMap((pkg: any) => 
                        pkg.vulnerabilities.map((v: any, idx: number) => (
                          <tr key={`${pkg.id}-${idx}`} className="hover:bg-[#111d35]/15">
                            <td className="py-3 font-bold text-gray-100">{v.cve}</td>
                            <td className="py-3 text-gray-300">{pkg.name} (v{pkg.version})</td>
                            <td className="py-3">
                              <span className={`inline-flex px-1.5 py-0.5 rounded text-[9px] font-extrabold uppercase ${
                                v.severity === 'Critical' ? 'bg-red-950/30 text-red-500' :
                                v.severity === 'High' ? 'bg-orange-950/30 text-[#f97316]' :
                                'bg-amber-950/30 text-amber-500'
                              }`}>
                                {v.severity}
                              </span>
                            </td>
                            <td className="py-3 font-mono text-gray-300 font-bold">{v.cvss}</td>
                            <td className="py-3 text-gray-400">
                              {v.exploit_exists ? 'Active Exploit Code Cataloged' : 'No public exploit listed'}
                            </td>
                            <td className="py-3 text-gray-400 text-right leading-relaxed font-sans max-w-xs truncate">
                              {v.recommendation}
                            </td>
                          </tr>
                        ))
                      )}
                      {scan.packages?.every((p: any) => p.vulnerabilities.length === 0) && (
                        <tr>
                          <td colSpan={6} className="py-12 text-center text-gray-500 text-xs">
                            No matched CVE vulnerabilities detected.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {activeTab === 'licenses' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-gray-800 text-gray-400 uppercase text-[9px] font-bold tracking-wider">
                        <th className="pb-3">Component Package</th>
                        <th className="pb-3">license string</th>
                        <th className="pb-3">Compliance Status</th>
                        <th className="pb-3">Conflict Risk score</th>
                        <th className="pb-3 text-right">legal details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-800/40">
                      {scan.packages?.flatMap((pkg: any) => 
                        pkg.license_details.map((l: any, idx: number) => (
                          <tr key={`${pkg.id}-${idx}`} className="hover:bg-[#111d35]/15">
                            <td className="py-3 font-bold text-gray-100">{pkg.name}</td>
                            <td className="py-3 font-mono text-gray-300">{l.raw_license}</td>
                            <td className="py-3">
                              <span className={`inline-flex px-1.5 py-0.5 rounded text-[8px] font-extrabold uppercase border ${
                                l.compatibility_status === 'Compatible' ? 'bg-emerald-950/20 border-emerald-950 text-emerald-400' :
                                l.compatibility_status === 'Warning' ? 'bg-amber-955/20 border-amber-950 text-amber-500' :
                                'bg-red-955/20 border-red-950 text-red-500'
                              }`}>
                                {l.compatibility_status}
                              </span>
                            </td>
                            <td className="py-3 font-bold text-gray-300">{l.legal_risk_score}</td>
                            <td className="py-3 text-gray-400 text-right leading-relaxed font-sans">
                              {l.conflict_description}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {activeTab === 'maint' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-gray-800 text-gray-400 uppercase text-[9px] font-bold tracking-wider">
                        <th className="pb-3">Component Package</th>
                        <th className="pb-3">Health Indices</th>
                        <th className="pb-3">bus factor</th>
                        <th className="pb-3">Archived status</th>
                        <th className="pb-3 text-right">Maintenance Score</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-800/40">
                      {scan.packages?.flatMap((pkg: any) => 
                        pkg.maintenance_risks.map((m: any, idx: number) => (
                          <tr key={`${pkg.id}-${idx}`} className="hover:bg-[#111d35]/15">
                            <td className="py-3 font-bold text-gray-100">{pkg.name}</td>
                            <td className="py-3 text-gray-400">
                              Downloads: {m.downloads} · Stars: {m.stars} · Open Issues: {m.open_issues}
                            </td>
                            <td className="py-3 text-gray-350">{m.bus_factor} developers</td>
                            <td className="py-3">
                              <span className={`inline-flex px-1.5 py-0.5 rounded text-[8px] font-extrabold uppercase border ${
                                m.archived || m.deprecated ? 'bg-red-950/20 border-red-950 text-red-400 animate-pulse' : 'bg-slate-800/80 border-slate-750 text-gray-400'
                              }`}>
                                {m.archived ? 'Archived' : m.deprecated ? 'Deprecated' : 'Active'}
                              </span>
                            </td>
                            <td className="py-3 text-right">
                              <span className={`font-bold text-xs ${m.maintenance_score >= 80 ? 'text-emerald-400' : m.maintenance_score >= 40 ? 'text-amber-400' : 'text-red-400'}`}>
                                {m.maintenance_score}%
                              </span>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
