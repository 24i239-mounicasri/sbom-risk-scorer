import networkx as nx
from typing import Dict, List, Set, Any, Tuple
from sqlalchemy.orm import Session
from app.models.models import Package, Dependency

class DependencyGraphEngine:
    def __init__(self, application_id: int, db: Session):
        self.application_id = application_id
        self.db = db
        self.graph = nx.DiGraph()
        
        # Load packages and dependencies into NetworkX
        self._build_graph()

    def _build_graph(self):
        """Populates the DiGraph nodes and edges from database records."""
        # Query all package nodes
        packages = self.db.query(Package).filter(Package.application_id == self.application_id).all()
        # Query all dependency links
        edges = self.db.query(Dependency).filter(Dependency.application_id == self.application_id).all()

        # Gather package info map
        self.pkg_map = {p.id: p for p in packages}
        self.pkg_by_name = {}
        for p in packages:
            self.pkg_by_name.setdefault(p.name, []).append(p)

        # Add nodes with metadata
        for pid, p in self.pkg_map.items():
            self.graph.add_node(
                p.name,
                package_id=p.id,
                version=p.version,
                license=p.license,
                depth=p.depth,
                relationship=p.relationship_type,
                severity=self._get_max_severity(p)
            )

        # Add edges
        for edge in edges:
            parent = self.pkg_map.get(edge.parent_package_id)
            child = self.pkg_map.get(edge.child_package_id)
            if parent and child:
                self.graph.add_edge(parent.name, child.name)

    def _get_max_severity(self, package: Package) -> str:
        """Returns the highest CVE severity level found inside the package."""
        if not package.vulnerabilities:
            return "Safe"
        severities = [v.severity for v in package.vulnerabilities]
        if "Critical" in severities: return "Critical"
        if "High" in severities: return "High"
        if "Medium" in severities: return "Medium"
        return "Low"

    def get_circular_dependencies(self) -> List[List[str]]:
        """Returns a list of cycles in the dependency graph."""
        try:
            return list(nx.simple_cycles(self.graph))
        except Exception:
            return []

    def get_diamond_dependencies(self) -> List[Dict[str, Any]]:
        """
        Detects Diamond Dependencies:
        Where a node A depends on B and C, which both eventually depend on D.
        """
        diamonds = []
        nodes = list(self.graph.nodes)
        
        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                u, v = nodes[i], nodes[j]
                
                # Find common descendants
                desc_u = nx.descendants(self.graph, u)
                desc_v = nx.descendants(self.graph, v)
                common_descendants = desc_u.intersection(desc_v)
                
                # Check for common ancestors
                if common_descendants:
                    anc_u = nx.ancestors(self.graph, u)
                    anc_v = nx.ancestors(self.graph, v)
                    common_ancestors = anc_u.intersection(anc_v)
                    
                    for root in common_ancestors:
                        for sink in common_descendants:
                            # Verify path independence (no edge u->v or v->u to ensure branching)
                            if not self.graph.has_edge(u, v) and not self.graph.has_edge(v, u):
                                # Verify paths exist
                                path_1 = nx.has_path(self.graph, root, u) and nx.has_path(self.graph, u, sink)
                                path_2 = nx.has_path(self.graph, root, v) and nx.has_path(self.graph, v, sink)
                                if path_1 and path_2:
                                    diamonds.append({
                                        "root": root,
                                        "fork_1": u,
                                        "fork_2": v,
                                        "sink": sink
                                    })
        return diamonds

    def get_version_conflicts(self) -> List[Dict[str, Any]]:
        """Identifies packages that have multiple versions loaded in the same project."""
        conflicts = []
        for name, pkgs in self.pkg_by_name.items():
            if len(pkgs) > 1:
                conflicts.append({
                    "package": name,
                    "versions": [p.version for p in pkgs],
                    "details": [
                        {
                            "version": p.version,
                            "depth": p.depth,
                            "relationship": p.relationship_type,
                            "severity": self._get_max_severity(p)
                        } for p in pkgs
                    ]
                })
        return conflicts

    def get_attack_paths(self) -> List[List[str]]:
        """
        Computes paths leading from direct roots (depth=1 direct packages) 
        to vulnerable packages containing High or Critical risks.
        """
        paths = []
        # Find vulnerable nodes containing High/Critical CVEs
        vuln_nodes = [
            node for node, data in self.graph.nodes(data=True)
            if data.get("severity") in ["Critical", "High"]
        ]
        
        # Find entry nodes (indegree == 0 or depth == 1 entries)
        root_nodes = [node for node, deg in self.graph.in_degree() if deg == 0]
        
        for root in root_nodes:
            for target in vuln_nodes:
                if root != target and nx.has_path(self.graph, root, target):
                    # Compute shortest path
                    try:
                        path = nx.shortest_path(self.graph, root, target)
                        paths.append(path)
                    except nx.NetworkXNoPath:
                        pass
        return paths

    def get_react_flow_data(self) -> Dict[str, Any]:
        """Formats the graph nodes and edges for React Flow representation in UI."""
        nodes = []
        edges = []
        
        # Calculate attack path elements to highlight them
        attack_paths = self.get_attack_paths()
        attack_edges = set()
        attack_nodes = set()
        for path in attack_paths:
            for i in range(len(path) - 1):
                attack_edges.add((path[i], path[i+1]))
            for node in path:
                attack_nodes.add(node)

        # Layout logic: node coordinate placement using depth-based spacing
        depth_nodes = {}
        for node, data in self.graph.nodes(data=True):
            depth = data.get("depth", 0)
            depth_nodes.setdefault(depth, []).append(node)

        # Distribute coordinate system
        x_spacing = 250
        y_spacing = 100
        
        pos = {}
        for depth, nodes_list in depth_nodes.items():
            height = len(nodes_list) * y_spacing
            start_y = -height / 2
            for idx, node in enumerate(nodes_list):
                pos[node] = (depth * x_spacing, start_y + idx * y_spacing)

        # Compose output Node schema
        for node, data in self.graph.nodes(data=True):
            nx_pos = pos.get(node, (0, 0))
            is_vuln_path = node in attack_nodes
            
            nodes.append({
                "id": node,
                "type": "customNode",
                "position": {"x": nx_pos[0], "y": nx_pos[1]},
                "data": {
                    "label": node,
                    "version": data.get("version"),
                    "license": data.get("license"),
                    "relationship": data.get("relationship"),
                    "severity": data.get("severity"),
                    "isAttackPath": is_vuln_path
                }
            })

        # Compose output Edge schema
        for idx, (source, target) in enumerate(self.graph.edges()):
            is_attack_link = (source, target) in attack_edges
            edges.append({
                "id": f"e-{source}-{target}-{idx}",
                "source": source,
                "target": target,
                "animated": is_attack_link,
                "style": {"stroke": "#ef4444" if is_attack_link else "#3b82f6", "strokeWidth": 2.5 if is_attack_link else 1.5}
            })

        return {
            "nodes": nodes,
            "edges": edges,
            "has_cycles": len(self.get_circular_dependencies()) > 0,
            "cycles": self.get_circular_dependencies(),
            "conflicts": self.get_version_conflicts(),
            "diamonds_count": len(self.get_diamond_dependencies()),
            "attack_paths": attack_paths
        }
