import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, GitCompare, ArrowRight, ShieldAlert, CheckCircle, AlertCircle, Plus, Minus, RefreshCw } from 'lucide-react';
import { sbomAPI, applicationsAPI } from '../services/api';

export default function CompareSBOMs() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const appId = id ? parseInt(id) : null;

  const [loading, setLoading] = useState(true);
  const [app, setApp] = useState<any>(null);
  const [scans, setScans] = useState<any[]>([]);

  // Selection states
  const [scanAId, setScanAId] = useState('');
  const [scanBId, setScanBId] = useState('');

  const [compareLoading, setCompareLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    async function loadScans() {
      if (!appId) return;
      try {
        const appList = await applicationsAPI.list();
        const appInfo = appList.find((a: any) => a.id === appId);
        setApp(appInfo);

        const list = await sbomAPI.listScans(appId);
        const completed = list.filter((s: any) => s.status === 'Completed');
        setScans(completed);
        
        if (completed.length >= 2) {
          setScanAId(completed[1].id.toString()); // older scan
          setScanBId(completed[0].id.toString()); // newer scan
        }
      } catch (e) {
        console.error("Failed to load scans for comparison:", e);
      } finally {
        setLoading(false);
      }
    }
    loadScans();
  }, [appId]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scanAId || !scanBId) {
      setError('Please select two distinct scans to compare.');
      return;
    }
    if (scanAId === scanBId) {
      setError('Selected scans must be separate uploads.');
      return;
    }

    setCompareLoading(true);
    setError('');
    setResult(null);

    try {
      const res = await sbomAPI.compare(parseInt(scanAId), parseInt(scanBId));
      setResult(res);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Comparison operation failed.');
    } finally {
      setCompareLoading(false);
    }
  };

  const getRiskIcon = (inf: string) => {
    switch (inf) {
      case 'positive':
        return <CheckCircle className="w-4 h-4 text-emerald-400" />;
      case 'negative':
        return <ShieldAlert className="w-4 h-4 text-red-400" />;
      default:
        return <AlertCircle className="w-4 h-4 text-gray-500" />;
    }
  };

  const getRiskLabel = (inf: string) => {
    switch (inf) {
      case 'positive': return 'Risk Reduced';
      case 'negative': return 'Risk Expanded';
      default: return 'No Impact';
    }
  };

  return (
    <div className="p-8 space-y-8 bg-[#090d16] min-h-screen text-white pb-16">
      {/* Navigation and titles */}
      <div>
        <button 
          onClick={() => navigate(`/applications/${appId}`)}
          className="text-xs text-gray-500 hover:text-[#00f2fe] font-semibold cursor-pointer mb-2 flex items-center gap-1"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to Product Audit
        </button>
        <h1 className="text-3xl font-extrabold tracking-tight text-white mb-2">
          Compare SBOM Versions: <span className="text-[#00f2fe]">{app?.name}</span>
        </h1>
        <p className="text-sm text-gray-400">
          Analyze dependency delta and security risk shifts between two recorded scan uploads.
        </p>
      </div>

      {loading ? (
        <div className="py-12 text-center text-gray-500 animate-pulse text-xs">
          Loading scans index...
        </div>
      ) : scans.length < 2 ? (
        <div className="cyber-card p-8 text-center text-gray-400 text-xs">
          This system only has {scans.length} completed scan output. 
          Upload another file version in the 'Ingestion center' to use comparison tools.
        </div>
      ) : (
        <div className="space-y-8">
          {/* Version picking form */}
          <div className="cyber-card p-6">
            <form onSubmit={handleSubmit} className="flex flex-col md:flex-row items-end gap-6">
              <div className="flex-1">
                <label className="block text-xs font-semibold text-gray-450 uppercase mb-2">
                  Original Scan (Base Version)
                </label>
                <select
                  value={scanAId}
                  onChange={(e) => setScanAId(e.target.value)}
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2.5 px-3 text-white text-xs focus:outline-none focus:border-[#00f2fe]"
                >
                  {scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.filename} ({new Date(s.created_at).toLocaleDateString()})
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex items-center justify-center py-2 text-gray-500">
                <GitCompare className="w-5 h-5" />
              </div>

              <div className="flex-1">
                <label className="block text-xs font-semibold text-gray-450 uppercase mb-2">
                  Target Scan (Updated Version)
                </label>
                <select
                  value={scanBId}
                  onChange={(e) => setScanBId(e.target.value)}
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2.5 px-3 text-white text-xs focus:outline-none focus:border-[#00f2fe]"
                >
                  {scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.filename} ({new Date(s.created_at).toLocaleDateString()})
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                disabled={compareLoading}
                className="btn-cyber px-5 py-2.5 flex items-center justify-center gap-2 cursor-pointer text-xs w-full md:w-auto"
              >
                {compareLoading ? (
                  <span className="w-4 h-4 border-2 border-slate-900 border-t-transparent rounded-full animate-spin"></span>
                ) : (
                  'Analyze Diffs'
                )}
              </button>
            </form>
            {error && (
              <p className="text-red-400 text-xs mt-3 flex items-center gap-1.5">
                <AlertCircle className="w-3.5 h-3.5 text-red-500" />
                {error}
              </p>
            )}
          </div>

          {/* Diff result graphs and tables */}
          {compareLoading ? (
            <div className="py-24 text-center text-gray-500 flex flex-col items-center justify-center">
              <span className="w-6 h-6 border-2 border-[#00f2fe] border-t-transparent rounded-full animate-spin mb-3"></span>
              Analyzing changes in dependency lists...
            </div>
          ) : result ? (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
              {/* Highlights Summary Card */}
              <div className="cyber-card p-6 flex flex-col justify-between h-fit">
                <div className="space-y-6">
                  <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400">
                    Delta Dashboard
                  </h3>
                  
                  {/* Risk Shift */}
                  <div className="p-4 bg-[#111e35]/30 rounded-lg border border-gray-800/80 text-center">
                    <span className="text-[10px] text-gray-500 block uppercase font-bold">Risk Scorer Delta</span>
                    <div className="flex items-center justify-center gap-4 mt-2">
                      <span className="text-2xl font-bold text-gray-400">{result.risk_score_a}</span>
                      <ArrowRight className="w-4 h-4 text-gray-500" />
                      <span className={`text-3xl font-extrabold ${result.risk_score_b < result.risk_score_a ? 'text-emerald-400' : result.risk_score_b > result.risk_score_a ? 'text-red-400' : 'text-gray-300'}`}>
                        {result.risk_score_b}
                      </span>
                    </div>
                    <span className={`text-[10px] mt-2 block font-extrabold uppercase ${result.risk_score_b < result.risk_score_a ? 'text-emerald-400' : result.risk_score_b > result.risk_score_a ? 'text-red-400' : 'text-gray-500'}`}>
                      {result.risk_score_b < result.risk_score_a 
                        ? `Improved (-${(result.risk_score_a - result.risk_score_b).toFixed(1)} pts)` 
                        : result.risk_score_b > result.risk_score_a 
                        ? `Worsened (+${(result.risk_score_b - result.risk_score_a).toFixed(1)} pts)`
                        : 'No Risk Change'}
                    </span>
                  </div>

                  {/* Added list, removed list */}
                  <div className="grid grid-cols-3 gap-3 text-center">
                    <div className="p-3 bg-[#111d35]/20 border border-gray-850 rounded">
                      <Plus className="w-4 h-4 text-emerald-400 mx-auto mb-1" />
                      <span className="text-[9px] uppercase font-bold text-gray-400">Added</span>
                      <div className="text-lg font-bold mt-0.5 text-gray-200">{result.added_count}</div>
                    </div>
                    <div className="p-3 bg-[#111d35]/20 border border-gray-850 rounded">
                      <Minus className="w-4 h-4 text-red-400 mx-auto mb-1" />
                      <span className="text-[9px] uppercase font-bold text-gray-400">Removed</span>
                      <div className="text-lg font-bold mt-0.5 text-gray-200">{result.removed_count}</div>
                    </div>
                    <div className="p-3 bg-[#111d35]/20 border border-gray-850 rounded">
                      <RefreshCw className="w-4 h-4 text-amber-400 mx-auto mb-1" />
                      <span className="text-[9px] uppercase font-bold text-gray-400">Shifted</span>
                      <div className="text-lg font-bold mt-0.5 text-gray-200">{result.modified_count}</div>
                    </div>
                  </div>
                </div>
                <div className="text-[10px] text-gray-500 mt-8 pt-4 border-t border-gray-800/40 leading-relaxed">
                  Base SBOM: {result.filename_a}<br />
                  Target SBOM: {result.filename_b}
                </div>
              </div>

              {/* Package detailed Table */}
              <div className="cyber-card p-6 lg:col-span-2">
                <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6">
                  Component Diffs Listing
                </h3>
                <div className="max-h-[500px] overflow-y-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-gray-800 text-gray-400 uppercase text-[9px] font-bold tracking-wider">
                        <th className="pb-3">Package</th>
                        <th className="pb-3">Original version</th>
                        <th className="pb-3">simulated version</th>
                        <th className="pb-3">Change Type</th>
                        <th className="pb-3 text-right">Risk Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-800/40">
                      {result.diff.map((item: any, idx: number) => (
                        <tr key={idx} className="hover:bg-[#111d35]/10">
                          <td className="py-2.5 font-bold text-gray-200">{item.name}</td>
                          <td className="py-2.5 text-gray-400 font-mono">{item.version_a || '—'}</td>
                          <td className="py-2.5 text-gray-400 font-mono">{item.version_b || '—'}</td>
                          <td className="py-2.5">
                            <span className={`inline-flex px-1.5 py-0.5 rounded text-[8px] font-bold uppercase border ${
                              item.change_type === 'added' ? 'bg-emerald-950/20 border-emerald-950 text-emerald-400' :
                              item.change_type === 'removed' ? 'bg-red-950/20 border-red-950 text-red-400' :
                              'bg-amber-950/20 border-amber-950 text-amber-400'
                            }`}>
                              {item.change_type}
                            </span>
                          </td>
                          <td className="py-2.5">
                            <div className="flex items-center gap-1.5 justify-end">
                              {getRiskIcon(item.risk_influence)}
                              <span className="text-[10px] text-gray-400 font-semibold">
                                {getRiskLabel(item.risk_influence)}
                              </span>
                            </div>
                          </td>
                        </tr>
                      ))}
                      {result.diff.length === 0 && (
                        <tr>
                          <td colSpan={5} className="py-8 text-center text-gray-500">
                            No differences detected between selected scans content.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          ) : (
            <div className="py-16 text-center text-gray-500 text-xs">
              Select two version uploads from dropdown options above to test diff.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
