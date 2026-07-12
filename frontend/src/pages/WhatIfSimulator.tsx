import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, Play, CheckCircle } from 'lucide-react';
import { riskAPI, sbomAPI, applicationsAPI } from '../services/api';

export default function WhatIfSimulator() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const appId = id ? parseInt(id) : null;

  const [loading, setLoading] = useState(true);
  const [app, setApp] = useState<any>(null);
  const [packages, setPackages] = useState<any[]>([]);
  
  // Selection keys
  const [selectedPkgId, setSelectedPkgId] = useState<string>('');
  const [targetVersion, setTargetVersion] = useState('');
  
  const [simLoading, setSimLoading] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    async function loadData() {
      if (!appId) return;
      try {
        const appList = await applicationsAPI.list();
        const appInfo = appList.find((a: any) => a.id === appId);
        setApp(appInfo);

        // Fetch packages for this application scan
        const scans = await sbomAPI.listScans(appId);
        const completedScan = scans.find((s: any) => s.status === 'Completed');
        if (completedScan) {
          const scanDetails = await sbomAPI.getScan(completedScan.id);
          // Packages are in completedScan.packages? Wait, in api.ts scanDetails contains packages list!
          // Yes, let's pull packages from scanDetails.packages
          setPackages(scanDetails.packages || []);
          if (scanDetails.packages && scanDetails.packages.length > 0) {
            setSelectedPkgId(scanDetails.packages[0].id.toString());
            // Pre-seed recommended patch version if exists
            const firstPkg = scanDetails.packages[0];
            const patchVer = firstPkg.vulnerabilities?.[0]?.recommendation?.includes('version') 
              ? firstPkg.vulnerabilities[0].recommendation.split('version')[-1].strip().rstrip('.')
              : '2.0.0';
            setTargetVersion(patchVer || '2.0.0');
          }
        }
      } catch (e) {
        console.error("Failed to load packages for simulation:", e);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, [appId]);

  // Handle dropdown package swap
  const handlePackageChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const pkgId = e.target.value;
    setSelectedPkgId(pkgId);
    
    const pkg = packages.find((p) => p.id.toString() === pkgId);
    if (pkg && pkg.vulnerabilities && pkg.vulnerabilities.length > 0) {
      const recVer = pkg.vulnerabilities[0].recommendation;
      // Extract version coordinate e.g. "Upgrade to version 2.17.1"
      const verRegex = /v?(\d+\.\d+\.\d+[\w\.\-]*)/i;
      const match = recVer.match(verRegex);
      if (match) {
        setTargetVersion(match[1]);
      } else {
        setTargetVersion('latest');
      }
    } else {
      setTargetVersion('1.0.0');
    }
  };

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appId || !selectedPkgId || !targetVersion) return;

    setSimLoading(true);
    setError('');
    setResult(null);

    try {
      const res = await riskAPI.simulate(appId, parseInt(selectedPkgId), targetVersion);
      setResult(res);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Recalculation failed during sandbox simulation.');
    } finally {
      setSimLoading(false);
    }
  };

  const getRiskColor = (score: number) => {
    if (score < 25) return 'text-emerald-400';
    if (score < 45) return 'text-amber-400';
    if (score < 65) return 'text-orange-400';
    return 'text-red-400';
  };

  const selectedPkg = packages.find((p) => p.id.toString() === selectedPkgId);

  return (
    <div className="p-8 space-y-8 bg-[#090d16] min-h-screen text-white pb-16">
      {/* Action Header */}
      <div>
        <button 
          onClick={() => navigate(`/applications/${appId}`)}
          className="text-xs text-gray-500 hover:text-[#00f2fe] font-semibold cursor-pointer mb-2 flex items-center gap-1"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back to Product Audit
        </button>
        <h1 className="text-3xl font-extrabold tracking-tight text-white mb-2">
          What-If Score Sandbox: <span className="text-[#00f2fe]">{app?.name}</span>
        </h1>
        <p className="text-sm text-gray-400">
          Simulate upgrading core dependencies or license shifts to review risk score changes instantly.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        {/* Setup Parameters Panel */}
        <div className="cyber-card p-6">
          <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6">
            Simulation Setup
          </h3>
          {loading ? (
            <div className="py-12 text-center text-gray-500 animate-pulse text-xs">
              Loading packages registry index...
            </div>
          ) : packages.length === 0 ? (
            <div className="py-12 text-center text-gray-500 text-xs">
              No packages found. Scan an SBOM first to unlock sandbox mode.
            </div>
          ) : (
            <form onSubmit={handleSimulate} className="space-y-6">
              {error && (
                <div className="p-3 bg-red-950/40 border border-red-500/50 rounded-lg text-red-200 text-xs">
                  {error}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-gray-450 uppercase mb-2">
                  Select Vulnerable Component
                </label>
                <select
                  value={selectedPkgId}
                  onChange={handlePackageChange}
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2.5 px-3 text-white text-xs focus:outline-none focus:border-[#00f2fe]"
                >
                  {packages.map((pkg) => (
                    <option key={pkg.id} value={pkg.id}>
                      {pkg.name} (v{pkg.version}) — {pkg.vulnerabilities.length} CVEs
                    </option>
                  ))}
                </select>
              </div>

              {selectedPkg && (
                <div className="p-3 bg-[#111e35]/30 rounded-lg border border-gray-800 space-y-2 text-xs">
                  <div className="flex justify-between">
                    <span className="text-gray-500">Current License:</span>
                    <span className="text-gray-300 font-semibold">{selectedPkg.license}</span>
                  </div>
                  {selectedPkg.vulnerabilities.length > 0 && (
                    <div>
                      <span className="text-gray-500 block mb-1">Unresolved CVE Recommendations:</span>
                      <div className="text-red-400 font-mono text-[10px] bg-red-950/20 p-1.5 rounded border border-red-950">
                        {selectedPkg.vulnerabilities[0].recommendation}
                      </div>
                    </div>
                  )}
                </div>
              )}

              <div>
                <label className="block text-xs font-semibold text-gray-450 uppercase mb-2">
                  Target Version Simulation
                </label>
                <input
                  type="text"
                  required
                  value={targetVersion}
                  onChange={(e) => setTargetVersion(e.target.value)}
                  placeholder="e.g. 2.17.1"
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2.5 px-3 text-white text-xs focus:outline-none focus:border-[#00f2fe]"
                />
              </div>

              <button
                type="submit"
                disabled={simLoading}
                className="w-full btn-cyber py-3 flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
              >
                {simLoading ? (
                  <span className="w-5 h-5 border-2 border-slate-900 border-t-transparent rounded-full animate-spin"></span>
                ) : (
                  <>
                    <Play className="w-4 h-4 fill-slate-900" />
                    Simulate Remediation
                  </>
                )}
              </button>
            </form>
          )}
        </div>

        {/* Results Panels */}
        <div className="cyber-card p-6 lg:col-span-2 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6">
              Recalculation Metrics Comparison
            </h3>

            {simLoading ? (
              <div className="py-24 text-center text-gray-500 flex flex-col items-center justify-center">
                <span className="w-6 h-6 border-2 border-[#00f2fe] border-t-transparent rounded-full animate-spin mb-3"></span>
                Recalculating weights and composite formulas...
              </div>
            ) : !result ? (
              <div className="py-24 text-center text-gray-400 text-xs border border-dashed border-gray-800 rounded-xl">
                Configure parameters and click 'Simulate Remediation' to review score predictions.
              </div>
            ) : (
              <div className="space-y-8">
                {/* Score comparison row */}
                <div className="grid grid-cols-2 gap-4">
                  <div className="p-4 bg-[#111e35]/20 border border-gray-800 rounded-xl text-center">
                    <span className="text-[10px] uppercase font-bold text-gray-500">Active Profile</span>
                    <div className={`text-4xl font-extrabold my-2 ${getRiskColor(result.original_risk_score)}`}>
                      {result.original_risk_score}
                    </div>
                    <span className="text-xs uppercase font-bold text-gray-400 bg-slate-800 px-2 py-0.5 rounded">
                      {result.original_category}
                    </span>
                  </div>

                  <div className="p-4 bg-[#00f2fe]/5 border border-[#00f2fe]/20 rounded-xl text-center shadow-lg shadow-[#00f2fe]/5">
                    <span className="text-[10px] uppercase font-bold text-[#00f2fe]">Simulated Profile</span>
                    <div className={`text-4xl font-extrabold my-2 ${getRiskColor(result.simulated_risk_score)}`}>
                      {result.simulated_risk_score}
                    </div>
                    <span className="text-xs uppercase font-bold text-[#00f2fe] bg-[#00f2fe]/10 px-2 py-0.5 rounded border border-[#00f2fe]/20">
                      {result.simulated_category}
                    </span>
                  </div>
                </div>

                {/* Score delta analysis */}
                <div className="space-y-4">
                  <h4 className="text-xs font-bold text-gray-400 uppercase tracking-wider">
                    Remediation Impact Report
                  </h4>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div className="p-3 bg-[#112240] rounded-lg border border-gray-800">
                      <span className="text-[10px] text-gray-500 block uppercase font-bold">CVEs Resolved</span>
                      <span className="text-lg font-bold text-emerald-400 mt-1 block">
                        -{result.vulnerabilities_removed_count} CVEs
                      </span>
                    </div>

                    <div className="p-3 bg-[#112240] rounded-lg border border-gray-800">
                      <span className="text-[10px] text-gray-500 block uppercase font-bold">Licensing Change</span>
                      <span className="text-lg font-bold text-gray-300 mt-1 block truncate">
                        {result.license_replaced_with}
                      </span>
                    </div>

                    <div className="p-3 bg-[#112240] rounded-lg border border-gray-800">
                      <span className="text-[10px] text-gray-500 block uppercase font-bold">Maintenance Score</span>
                      <span className={`text-lg font-bold mt-1 block ${result.maintenance_score_change >= 0 ? 'text-emerald-400' : 'text-red-400'}`}>
                        {result.maintenance_score_change >= 0 ? '+' : ''}{result.maintenance_score_change} pts
                      </span>
                    </div>
                  </div>
                </div>

                <div className="p-4 bg-emerald-950/20 border border-emerald-500/30 rounded-lg flex items-start gap-3">
                  <CheckCircle className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
                  <div>
                    <h5 className="text-xs font-bold text-emerald-300 uppercase mb-1">
                      Remediation Validation
                    </h5>
                    <p className="text-xs text-gray-400 leading-relaxed font-sans">
                      {result.remediation_details}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </div>
          <div className="text-xs text-gray-500 border-t border-gray-800/40 pt-4 mt-6">
            Recalculation relies on composite scores weighting coefficients: 40% Vulnerabilities CVSS, 20% License compatibility, 20% Maintenance indicators, 10% depth penalty, 10% criticality impact.
          </div>
        </div>
      </div>
    </div>
  );
}
