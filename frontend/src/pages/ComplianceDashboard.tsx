import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, CheckCircle, AlertTriangle, XCircle } from 'lucide-react';
import { riskAPI, applicationsAPI } from '../services/api';

export default function ComplianceDashboard() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const appId = id ? parseInt(id) : null;

  const [loading, setLoading] = useState(true);
  const [app, setApp] = useState<any>(null);
  const [audit, setAudit] = useState<any>(null);

  useEffect(() => {
    async function loadCompliance() {
      if (!appId) return;
      try {
        const appList = await applicationsAPI.list();
        const appInfo = appList.find((a: any) => a.id === appId);
        setApp(appInfo);

        const data = await riskAPI.getCompliance(appId);
        setAudit(data);
      } catch (e) {
        console.error("Failed to load compliance audit checklist:", e);
      } finally {
        setLoading(false);
      }
    }
    loadCompliance();
  }, [appId]);

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'Pass':
        return <CheckCircle className="w-5 h-5 text-emerald-400" />;
      case 'Warning':
        return <AlertTriangle className="w-5 h-5 text-amber-400 font-bold" />;
      default:
        return <XCircle className="w-5 h-5 text-red-500 fill-red-950/20" />;
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'Pass':
        return 'bg-emerald-950/40 border border-emerald-500/30 text-emerald-400';
      case 'Warning':
        return 'bg-amber-950/40 border border-amber-500/30 text-amber-400';
      default:
        return 'bg-red-950/40 border border-red-500/30 text-red-400';
    }
  };

  return (
    <div className="p-8 space-y-8 bg-[#090d16] min-h-screen text-white pb-16">
      {/* Top Breadcrumb */}
      <div>
        <button 
          onClick={() => navigate(`/applications/${appId}`)}
          className="text-xs text-gray-500 hover:text-[#00f2fe] font-semibold cursor-pointer mb-2 flex items-center gap-1"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to Product Audit
        </button>
        <h1 className="text-3xl font-extrabold tracking-tight text-white mb-2">
          Regulatory Compliance Center: <span className="text-[#00f2fe]">{app?.name}</span>
        </h1>
        <p className="text-sm text-gray-400">
          Verify product parameters compliance against security standards including NIST SP 800-218, EO-14028, and OWASP.
        </p>
      </div>

      {loading ? (
        <div className="py-24 text-center text-gray-500 animate-pulse text-sm">
          Generating compliance audit checklist...
        </div>
      ) : !audit ? (
        <div className="cyber-card p-8 text-center text-gray-500 text-xs">
          Audit database record empty for this application.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
          {/* Executive compliance gauge card */}
          <div className="cyber-card p-6 flex flex-col items-center justify-center text-center h-fit">
            <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6 self-start">
              Governance Score
            </h3>

            <div className="relative w-36 h-36 flex items-center justify-center">
              {/* Circular progress bar */}
              <svg className="w-full h-full transform -rotate-90">
                <circle
                  cx="72"
                  cy="72"
                  r="56"
                  className="stroke-gray-800"
                  strokeWidth="8"
                  fill="transparent"
                />
                <circle
                  cx="72"
                  cy="72"
                  r="56"
                  stroke={audit.compliance_score >= 80 ? '#10b981' : audit.compliance_score >= 50 ? '#f59e0b' : '#ef4444'}
                  strokeWidth="8"
                  fill="transparent"
                  strokeDasharray="351.8"
                  strokeDashoffset={351.8 - (audit.compliance_score / 100) * 351.8}
                  strokeLinecap="round"
                  className="transition-all duration-1000 ease-out"
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-3xl font-extrabold">{audit.compliance_score}%</span>
                <span className="text-[10px] uppercase text-gray-500 font-bold mt-0.5">Rating</span>
              </div>
            </div>

            <div className="mt-6 space-y-2">
              <h4 className="font-extrabold text-sm uppercase">
                {audit.compliance_score >= 80 ? 'Compliant Status' : audit.compliance_score >= 50 ? 'Needs Attention' : 'Compliance Failure'}
              </h4>
              <p className="text-[11px] text-gray-500 leading-relaxed max-w-xs mx-auto">
                Represents aggregate checklist evaluations completed. Missing PURLs, active critical CVEs, and copyleft licensing violations reduce points.
              </p>
            </div>
          </div>

          {/* Individual policy items listing */}
          <div className="cyber-card p-6 lg:col-span-2 space-y-6">
            <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400">
              Assurance Policy Checklist
            </h3>

            <div className="space-y-4">
              {audit.policies.map((p: any) => (
                <div 
                  key={p.id}
                  className="p-4 bg-[#111e35]/25 border border-gray-850 rounded-xl space-y-3"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-bold text-[#00f2fe] uppercase tracking-wider bg-[#00f2fe]/10 px-2 py-0.5 rounded border border-[#00f2fe]/15">
                          {p.framework}
                        </span>
                        <h4 className="font-bold text-sm text-gray-200">{p.name}</h4>
                      </div>
                      <p className="text-xs text-gray-400 font-sans leading-relaxed pt-1">
                        {p.description}
                      </p>
                    </div>
                    <div className="flex flex-col items-end gap-1.5 shrink-0">
                      <div className="flex items-center gap-1.5">
                        {getStatusIcon(p.status)}
                        <span className={`inline-flex px-1.5 py-0.5 rounded text-[9px] font-extrabold uppercase ${getStatusBadge(p.status)}`}>
                          {p.status}
                        </span>
                      </div>
                      <span className="text-[10px] text-gray-500 font-semibold">{p.score}/100 pts</span>
                    </div>
                  </div>

                  <div className="p-2.5 bg-slate-900/50 rounded border border-slate-800/40 text-[11px] font-mono text-gray-400">
                    <span className="font-bold text-gray-500">Audit details:</span> {p.details}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
