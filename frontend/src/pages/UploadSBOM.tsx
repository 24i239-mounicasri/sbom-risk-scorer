import { useEffect, useState, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Upload, FileText, AlertTriangle } from 'lucide-react';
import { sbomAPI, applicationsAPI } from '../services/api';

export default function UploadSBOM() {
  const navigate = useNavigate();
  const fileInputRef = useRef<HTMLInputElement>(null);
  
  const [apps, setApps] = useState<any[]>([]);
  const [selectedAppId, setSelectedAppId] = useState<string>('new');
  const [newAppName, setNewAppName] = useState('');
  const [criticality, setCriticality] = useState('Medium');
  
  const [dragActive, setDragActive] = useState(false);
  const [files, setFiles] = useState<File[]>([]);
  const [uploadLogs, setUploadLogs] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');

  useEffect(() => {
    async function loadApps() {
      try {
        const list = await applicationsAPI.list();
        setApps(list);
      } catch (e) {
        console.error("Failed to load applications list", e);
      }
    }
    loadApps();
  }, []);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const validateFileSize = (file: File): boolean => {
    const limits = 100 * 1024 * 1024; // 100MB
    if (file.size > limits) {
      setErrorMessage(`File '${file.name}' exceeds the 100MB limit.`);
      return false;
    }
    return true;
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    setErrorMessage('');

    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const droppedFiles = Array.from(e.dataTransfer.files);
      const validFiles = droppedFiles.filter(validateFileSize);
      setFiles((prev) => [...prev, ...validFiles]);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setErrorMessage('');
    if (e.target.files && e.target.files[0]) {
      const selectedFiles = Array.from(e.target.files);
      const validFiles = selectedFiles.filter(validateFileSize);
      setFiles((prev) => [...prev, ...validFiles]);
    }
  };

  const removeFile = (idx: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleUploadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (files.length === 0) {
      setErrorMessage('Please select or drag at least one SBOM file.');
      return;
    }

    setLoading(true);
    setErrorMessage('');

    // If new app name is parsed, create application record first
    let appIdObj: number | null = null;
    
    try {
      if (selectedAppId === 'new') {
        if (!newAppName.trim()) {
          setErrorMessage('Please specify an Application Name.');
          setLoading(false);
          return;
        }
        
        // Create Application first
        const appRes = await applicationsAPI.create({
          name: newAppName,
          business_criticality: criticality,
          department: 'Engineering Scans',
          project: 'Upload Project'
        });
        appIdObj = appRes.id;
        // Reload apps list
        const list = await applicationsAPI.list();
        setApps(list);
      } else {
        appIdObj = parseInt(selectedAppId);
      }

      // Execute bulk uploads
      const logs: any[] = [];
      for (const file of files) {
        try {
          const res = await sbomAPI.upload(appIdObj, null, file);
          logs.push({
            name: file.name,
            status: 'Scanning',
            details: `Successfully uploaded. Scan queued (ID: ${res.id}).`,
            appId: appIdObj
          });
        } catch (err: any) {
          logs.push({
            name: file.name,
            status: 'Failed',
            details: err.response?.data?.detail || 'Upload failed during transmission.'
          });
        }
      }

      setUploadLogs(logs);
      setFiles([]);
      setNewAppName('');
      
      // If single file uploaded, we can navigate directly to the app details in 2.5s
      if (logs.length === 1 && logs[0].status === 'Scanning') {
        setTimeout(() => {
          navigate(`/applications/${appIdObj}`);
        }, 2000);
      }
      
    } catch (err: any) {
      setErrorMessage(err.response?.data?.detail || 'Global upload handler failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="p-8 space-y-8 bg-[#090d16] min-h-screen text-white pb-16">
      <div>
        <h1 className="text-3xl font-extrabold tracking-tight text-white mb-2">
          SBOM Ingestion Center
        </h1>
        <p className="text-sm text-gray-400">
          Upload products Software Bill of Materials (SPDX, CycloneDX, or CSV) for supply chain hazard scans.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        {/* Upload fields */}
        <div className="cyber-card p-6 lg:col-span-2">
          <form onSubmit={handleUploadSubmit} className="space-y-6">
            {errorMessage && (
              <div className="p-3 bg-red-950/40 border border-red-500/50 rounded-lg text-red-200 text-xs flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-red-500" />
                {errorMessage}
              </div>
            )}

            {/* Application select section */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
                  Target Product / Application
                </label>
                <select
                  value={selectedAppId}
                  onChange={(e) => setSelectedAppId(e.target.value)}
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2.5 px-3 text-white text-sm focus:outline-none focus:border-[#00f2fe]/70"
                >
                  <option value="new">+ Setup New System Profiles</option>
                  {apps.map((app) => (
                    <option key={app.id} value={app.id}>{app.name}</option>
                  ))}
                </select>
              </div>

              {selectedAppId === 'new' && (
                <div>
                  <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
                    New Application Name
                  </label>
                  <input
                    type="text"
                    required
                    value={newAppName}
                    onChange={(e) => setNewAppName(e.target.value)}
                    placeholder="e.g. Gateway microservice"
                    className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2 px-3 text-white text-sm focus:outline-none focus:border-[#00f2fe]/70"
                  />
                </div>
              )}
            </div>

            {selectedAppId === 'new' && (
              <div>
                <label className="block text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
                  Business Criticality
                </label>
                <div className="flex gap-4">
                  {['Low', 'Medium', 'High', 'Critical'].map((level) => (
                    <label 
                      key={level}
                      className={`flex-1 text-center py-2 border rounded-lg text-xs font-bold uppercase cursor-pointer transition-colors ${
                        criticality === level 
                          ? 'bg-[#00f2fe]/20 border-[#00f2fe] text-[#00f2fe]' 
                          : 'border-slate-800 text-gray-500 hover:border-slate-700 hover:text-gray-300'
                      }`}
                    >
                      <input 
                        type="radio" 
                        name="criticality" 
                        value={level} 
                        checked={criticality === level}
                        onChange={() => setCriticality(level)}
                        className="sr-only" 
                      />
                      {level}
                    </label>
                  ))}
                </div>
              </div>
            )}

            {/* Drag and Drop Region */}
            <div 
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`border-2 border-dashed rounded-xl p-12 text-center transition-all cursor-pointer ${
                dragActive 
                  ? 'border-[#00f2fe] bg-[#00f2fe]/5 shadow-inner' 
                  : 'border-gray-800 hover:border-slate-700 bg-[#0d1527]/30 hover:bg-[#0d1527]/60'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                onChange={handleFileChange}
                accept=".json,.csv"
                className="hidden"
              />
              <Upload className="w-12 h-12 text-gray-500 mx-auto mb-4 animate-bounce" />
              <p className="text-sm font-semibold text-gray-200">
                Drag and drop your SBOM files here
              </p>
              <p className="text-xs text-gray-500 mt-2">
                CycloneDX JSON, SPDX JSON, or CSV (Max: 100MB per file)
              </p>
            </div>

            {/* Selected files stack */}
            {files.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Files Selected for Scan Queue ({files.length})
                </h4>
                <div className="max-h-40 overflow-y-auto divide-y divide-gray-850">
                  {files.map((file, idx) => (
                    <div key={idx} className="flex items-center justify-between py-2 text-xs">
                      <div className="flex items-center gap-2">
                        <FileText className="w-4 h-4 text-[#00f2fe]" />
                        <span className="font-semibold text-gray-300">{file.name}</span>
                        <span className="text-gray-500">({(file.size / 1024).toFixed(1)} KB)</span>
                      </div>
                      <button 
                        type="button"
                        onClick={(e) => { e.stopPropagation(); removeFile(idx); }}
                        className="text-red-400 hover:text-red-300 font-bold px-2 py-0.5 cursor-pointer"
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <button
              type="submit"
              disabled={loading || files.length === 0}
              className="w-full btn-cyber py-3 flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
            >
              {loading ? (
                <span className="w-5 h-5 border-2 border-slate-900 border-t-transparent rounded-full animate-spin"></span>
              ) : (
                `Initiate Scan Engine (${files.length} Files)`
              )}
            </button>
          </form>
        </div>

        {/* Upload logs / Scan logs */}
        <div className="cyber-card p-6">
          <h3 className="text-sm font-semibold tracking-wider uppercase text-gray-400 mb-6">
            Upload Status Tracker
          </h3>
          <div className="space-y-4">
            {uploadLogs.map((log, idx) => (
              <div key={idx} className="p-3 bg-[#111e35]/30 rounded-lg border border-gray-800">
                <div className="flex items-center justify-between mb-2">
                  <span className="font-bold text-xs truncate max-w-[200px] text-gray-200">{log.name}</span>
                  <span className={`inline-flex px-1.5 py-0.5 rounded text-[9px] font-bold uppercase ${
                    log.status === 'Scanning' ? 'bg-blue-950/60 border border-blue-500/50 text-blue-400' : 'bg-red-950/60 border border-red-500/50 text-red-500'
                  }`}>
                    {log.status}
                  </span>
                </div>
                <p className="text-gray-400 text-[11px] leading-relaxed">{log.details}</p>
                {log.status === 'Scanning' && (
                  <button
                    onClick={() => navigate(`/applications/${log.appId}`)}
                    className="text-[#00f2fe] hover:underline text-[10px] font-bold mt-3 block cursor-pointer"
                  >
                    Open Product Audit View &rarr;
                  </button>
                )}
              </div>
            ))}
            {uploadLogs.length === 0 && (
              <div className="text-center py-16 text-gray-500 text-xs">
                No scans queued in this session.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
