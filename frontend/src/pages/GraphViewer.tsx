import { useEffect, useState, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ReactFlow, MiniMap, Controls, Background, useNodesState, useEdgesState, Panel } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { ShieldAlert, Search, RefreshCw, AlertTriangle, Play } from 'lucide-react';
import { graphAPI, applicationsAPI } from '../services/api';

// Custom Node Component to compile neat cyber styles
const CustomNode = ({ data }: any) => {
  const getSeverityBg = (sev: string) => {
    switch (sev) {
      case 'Critical': return 'bg-red-950/80 border-red-500 shadow-lg shadow-red-500/20';
      case 'High': return 'bg-orange-950/80 border-orange-500 shadow-lg shadow-orange-500/10';
      case 'Medium': return 'bg-amber-950/80 border-amber-500';
      case 'Low': return 'bg-emerald-950/80 border-emerald-500';
      default: return 'bg-slate-900/90 border-slate-700';
    }
  };

  const borderClass = data.isAttackPath 
    ? 'border-red-500 border-2 animate-pulse shadow-md shadow-red-500/30' 
    : 'border';

  return (
    <div className={`p-3 rounded-lg text-white font-sans text-xs w-48 ${getSeverityBg(data.severity)} ${borderClass}`}>
      <div className="flex items-center justify-between mb-1.5 border-b border-gray-800/40 pb-1">
        <span className="font-extrabold truncate max-w-[120px] text-gray-100">{data.label}</span>
        <span className="text-[9px] bg-slate-800 text-gray-400 px-1 py-0.5 rounded font-mono">
          v{data.version}
        </span>
      </div>
      <div className="flex flex-col gap-1 text-[10px]">
        <div className="flex justify-between">
          <span className="text-gray-400">License:</span>
          <span className="font-semibold text-gray-300 truncate max-w-[90px]">{data.license}</span>
        </div>
        <div className="flex justify-between">
          <span className="text-gray-400">Type:</span>
          <span className={`font-semibold ${data.relationship === 'Direct' ? 'text-[#00f2fe]' : 'text-gray-500'}`}>
            {data.relationship}
          </span>
        </div>
        {data.severity !== 'Safe' && (
          <div className="flex items-center gap-1.5 mt-1 font-bold text-red-400 text-[9px] uppercase tracking-wider">
            <ShieldAlert className="w-3 h-3 text-red-500" />
            CVE Alert ({data.severity})
          </div>
        )}
      </div>
    </div>
  );
};

const nodeTypes = {
  customNode: CustomNode,
};

export default function GraphViewer() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const appId = id ? parseInt(id) : null;

  const [app, setApp] = useState<any>(null);
  const [nodes, setNodes, onNodesChange] = useNodesState<any>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<any>([]);
  
  const [rawNodes, setRawNodes] = useState<any[]>([]);
  const [rawEdges, setRawEdges] = useState<any[]>([]);

  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [highlightAttack, setHighlightAttack] = useState(true);
  const [stats, setStats] = useState<any>(null);

  const fetchGraphData = useCallback(async () => {
    if (!appId) return;
    setLoading(true);
    try {
      const appList = await applicationsAPI.list();
      const appInfo = appList.find((a: any) => a.id === appId);
      setApp(appInfo || { name: 'Application Graph' });

      const res = await graphAPI.getGraph(appId);
      setStats(res);
      setRawNodes(res.nodes);
      setRawEdges(res.edges);

      setNodes(res.nodes);
      setEdges(res.edges);
    } catch (e) {
      console.error("Failed to load graph nodes:", e);
    } finally {
      setLoading(false);
    }
  }, [appId, setNodes, setEdges]);

  useEffect(() => {
    fetchGraphData();
  }, [fetchGraphData]);

  // Execute Search query filters
  useEffect(() => {
    if (!rawNodes.length) return;
    
    const query = searchQuery.trim().toLowerCase();
    
    // Map Search highlight
    const nextNodes = rawNodes.map((node) => {
      const match = query !== '' && node.id.toLowerCase().includes(query);
      return {
        ...node,
        data: {
          ...node.data,
          // Highlight search Node by setting glowing classes
          isHighlightedSearch: match
        },
        style: match ? { border: '2.5px solid #00f2fe', boxShadow: '0 0 15px #00f2fe' } : {}
      };
    });
    
    setNodes(nextNodes);
  }, [searchQuery, rawNodes, setNodes]);

  // Toggle Attack Path Highlights
  const toggleAttackHighlight = () => {
    const nextHighlight = !highlightAttack;
    setHighlightAttack(nextHighlight);

    if (nextHighlight) {
      setNodes(rawNodes);
      setEdges(rawEdges);
    } else {
      // Clear attack-path animation highlights
      const cleanNodes = rawNodes.map((n) => ({
        ...n,
        data: { ...n.data, isAttackPath: false }
      }));
      const cleanEdges = rawEdges.map((e) => ({
        ...e,
        animated: false,
        style: { ...e.style, stroke: '#3b82f6', strokeWidth: 1.5 }
      }));
      setNodes(cleanNodes);
      setEdges(cleanEdges);
    }
  };

  return (
    <div className="h-screen bg-[#090d16] flex flex-col text-white relative">
      {/* Top action header panel */}
      <div className="p-4 bg-[#0d1527] border-b border-gray-800 flex items-center justify-between z-10">
        <div>
          <button 
            onClick={() => navigate(`/applications/${appId}`)}
            className="text-xs text-gray-500 hover:text-[#00f2fe] font-semibold cursor-pointer mb-1 block"
          >
            &larr; Back to Product Audit Dashboard
          </button>
          <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
            Supply Chain Map: <span className="text-[#00f2fe]">{app?.name}</span>
          </h1>
        </div>

        {/* Search controls */}
        <div className="flex items-center gap-4">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-gray-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search package..."
              className="bg-[#111e35] border border-gray-800 rounded-lg py-1.5 pl-9 pr-4 text-white text-xs placeholder-gray-500 focus:outline-none focus:border-[#00f2fe]"
            />
          </div>
          
          <button
            onClick={toggleAttackHighlight}
            className={`px-3 py-1.5 border rounded-lg text-xs font-semibold flex items-center gap-1.5 cursor-pointer ${
              highlightAttack 
                ? 'bg-red-950/30 border-red-500 text-red-400' 
                : 'border-slate-800 hover:border-slate-700 text-gray-400'
            }`}
          >
            <Play className={`w-3.5 h-3.5 ${highlightAttack ? 'text-red-500' : ''}`} />
            Attack Paths
          </button>

          <button
            onClick={fetchGraphData}
            className="p-2 border border-slate-800 rounded-lg hover:border-slate-700 text-gray-400 hover:text-white cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main Flow Canvas viewport */}
      <div className="flex-1 w-full relative z-0">
        {loading ? (
          <div className="absolute inset-0 flex items-center justify-center bg-[#090d16]/80 text-sm">
            <span className="w-6 h-6 border-2 border-[#00f2fe] border-t-transparent rounded-full animate-spin mr-3"></span>
            Building dependency tree model...
          </div>
        ) : nodes.length === 0 ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center text-center p-8 bg-[#090d16]">
            <AlertTriangle className="w-12 h-12 text-[#f59e0b] mb-4" />
            <div className="text-base font-bold text-gray-300">Package Tree Empty</div>
            <p className="text-xs text-gray-500 mt-2 max-w-sm">
              Verify an SBOM was uploaded and completed checking for this application.
            </p>
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={nodeTypes}
            fitView
            minZoom={0.2}
            maxZoom={1.5}
          >
            <Background color="#112240" gap={16} />
            <Controls className="react-flow-controls bg-[#0d1527] border border-gray-800 text-white fill-white" />
            <MiniMap 
              nodeColor={(n: any) => {
                if (n.data.severity === 'Critical') return '#ef4444';
                if (n.data.severity === 'High') return '#f97316';
                if (n.data.severity === 'Medium') return '#f59e0b';
                if (n.data.severity === 'Low') return '#10b981';
                return '#1e293b';
              }}
              className="bg-[#0d1527] border border-gray-800 rounded-lg"
              maskColor="rgba(9, 13, 22, 0.7)"
            />

            {/* Left Top Graph Diagnostic panel */}
            <Panel position="top-left" className="bg-[#0d1527]/90 border border-gray-800/80 p-4 rounded-lg max-w-sm backdrop-blur shadow-2xl">
              <h3 className="text-xs uppercase font-extrabold tracking-wider text-gray-400 mb-3">
                Dependency Topology Insights
              </h3>
              <div className="space-y-2.5 text-xs">
                <div className="flex justify-between gap-12">
                  <span className="text-gray-500">Cycles Detected:</span>
                  <span className={`font-bold ${stats?.has_cycles ? 'text-red-400' : 'text-emerald-400'}`}>
                    {stats?.has_cycles ? `Yes (${stats?.cycles.length} loop)` : 'None'}
                  </span>
                </div>
                <div className="flex justify-between gap-12">
                  <span className="text-gray-500">Version Conflicts:</span>
                  <span className={`font-bold ${stats?.conflicts.length > 0 ? 'text-amber-400 animate-pulse' : 'text-emerald-400'}`}>
                    {stats?.conflicts.length > 0 ? `${stats.conflicts.length} package` : '0 conflict'}
                  </span>
                </div>
                <div className="flex justify-between gap-12">
                  <span className="text-gray-500">Diamond Branches:</span>
                  <span className="font-bold text-gray-300">
                    {stats?.diamonds_count || 0}
                  </span>
                </div>
                <div className="flex justify-between gap-12">
                  <span className="text-gray-500">Attack Path Nodes:</span>
                  <span className="font-bold text-red-500">
                    {stats?.attack_paths?.length || 0} vulnerable paths
                  </span>
                </div>
              </div>

              {stats?.conflicts.length > 0 && (
                <div className="mt-4 pt-3 border-t border-gray-800/30">
                  <div className="text-[10px] font-bold text-amber-500 mb-1.5 uppercase tracking-wider">
                    Conflict details:
                  </div>
                  <div className="max-h-24 overflow-y-auto space-y-1.5 text-[11px]">
                    {stats.conflicts.map((conf: any) => (
                      <div key={conf.package} className="bg-amber-950/20 border border-amber-900/40 p-1.5 rounded">
                        <span className="font-bold text-amber-400">{conf.package}</span>: contains multiple versions (<code>{conf.versions.join(', ')}</code>)
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </Panel>
          </ReactFlow>
        )}
      </div>
    </div>
  );
}
