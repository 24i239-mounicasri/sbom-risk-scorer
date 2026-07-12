import json
import csv
import io
import re
from typing import Dict, List, Tuple, Any, Optional

class SBOMParser:
    @staticmethod
    def detect_format(content: str) -> str:
        """Detects the SBOM format based on unique identifiers in raw string content."""
        # Try parsing as JSON first
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                if data.get("bomFormat") == "CycloneDX" or "components" in data:
                    return "CycloneDX"
                if "spdxVersion" in data or "packages" in data:
                    return "SPDX"
        except json.JSONDecodeError:
            pass

        # Try mapping lines for CSV characteristics
        lines = content.strip().split("\n")
        if len(lines) > 0:
            header = lines[0].lower()
            if "package" in header and "version" in header:
                return "CSV"

        # Guess default
        if "cyclonedx" in content.lower():
            return "CycloneDX"
        if "spdx" in content.lower():
            return "SPDX"
            
        return "Unknown"

    @classmethod
    def parse(cls, content: str, filename: str) -> Tuple[str, List[Dict[str, Any]], List[Tuple[str, str]]]:
        """
        Parses SBOM file contents.
        Returns:
            Tuple: (application_name, packages_list, dependency_edges_list)
            where packages_list items contain:
                {name, version, purl, supplier, license, hashes, external_refs, depth, relationship_type}
            dependency_edges_list items contain:
                (parent_package_name_or_purl, child_package_name_or_purl)
        """
        fmt = cls.detect_format(content)
        if fmt == "CycloneDX":
            return cls._parse_cyclonedx(content, filename)
        elif fmt == "SPDX":
            return cls._parse_spdx(content, filename)
        elif fmt == "CSV":
            return cls._parse_csv(content, filename)
        else:
            raise ValueError("Unsupported SBOM format. Provide a CycloneDX JSON, SPDX JSON, or standard CSV file.")

    @staticmethod
    def _parse_cyclonedx(content: str, filename: str) -> Tuple[str, List[Dict[str, Any]], List[Tuple[str, str]]]:
        data = json.loads(content)
        
        # Determine application name
        app_name = "Imported App"
        metadata = data.get("metadata", {})
        component = metadata.get("component", {})
        if component.get("name"):
            app_name = component["name"]
        else:
            # Fallback to filename
            app_name = re.sub(r"\.json$", "", filename, flags=re.I)
            
        packages = []
        # Mapping ref -> package dict
        ref_map = {}
        
        components = data.get("components", [])
        
        # Include root class application component if defined
        if component:
            root_ref = component.get("bom-ref", "root-app")
            component_pkg = {
                "name": component.get("name", app_name),
                "version": component.get("version", "1.0.0"),
                "purl": component.get("purl"),
                "supplier": component.get("supplier", {}).get("name") or component.get("publisher"),
                "license": "Proprietary", 
                "hashes": {h.get("alg", ""): h.get("content", "") for h in component.get("hashes", [])} if component.get("hashes") else {},
                "external_refs": component.get("externalReferences", []),
                "depth": 0,
                "relationship_type": "Direct",
                "bom-ref": root_ref
            }
            ref_map[root_ref] = component_pkg
            
        # Parse libraries
        for comp in components:
            bom_ref = comp.get("bom-ref") or f"{comp.get('name')}-{comp.get('version')}"
            
            # Extract licensing information
            lic_str = "Unknown"
            licenses = comp.get("licenses", [])
            if licenses:
                item = licenses[0]
                if "license" in item:
                    lic_str = item["license"].get("id") or item["license"].get("name") or "Unknown"
                elif "expression" in item:
                    lic_str = item.get("expression") or "Unknown"
                    
            pkg = {
                "name": comp.get("name"),
                "version": comp.get("version", "0.0.0"),
                "purl": comp.get("purl"),
                "supplier": comp.get("supplier", {}).get("name") or comp.get("publisher") or "Unknown",
                "license": lic_str,
                "hashes": {h.get("alg", ""): h.get("content", "") for h in comp.get("hashes", [])} if comp.get("hashes") else {},
                "external_refs": comp.get("externalReferences", []),
                "depth": 1, # default, will recalulate downstream
                "relationship_type": "Direct",
                "bom-ref": bom_ref
            }
            packages.append(pkg)
            ref_map[bom_ref] = pkg

        # Extract dependency connections
        edges = []
        dependencies = data.get("dependencies", [])
        for dep in dependencies:
            parent_ref = dep.get("ref")
            depends_on = dep.get("dependsOn", [])
            for child_ref in depends_on:
                parent_pkg = ref_map.get(parent_ref)
                child_pkg = ref_map.get(child_ref)
                
                # Check mapping
                if parent_pkg and child_pkg:
                    edges.append((parent_pkg["name"], child_pkg["name"]))
                    # Mark child depth / relation
                    if parent_ref != component.get("bom-ref", "root-app"):
                        child_pkg["relationship_type"] = "Transitive"
                        child_pkg["depth"] = max(child_pkg["depth"], parent_pkg["depth"] + 1)
                    else:
                        child_pkg["relationship_type"] = "Direct"
                        child_pkg["depth"] = 1

        # Fallback if no explicit dependencies graph is mapped
        if not edges and packages:
            for p in packages:
                edges.append((app_name, p["name"]))

        return app_name, packages, edges

    @staticmethod
    def _parse_spdx(content: str, filename: str) -> Tuple[str, List[Dict[str, Any]], List[Tuple[str, str]]]:
        data = json.loads(content)
        
        # Determine application name
        app_name = data.get("name") or re.sub(r"\.json$", "", filename, flags=re.I)
        
        packages = []
        pkg_map = {} # spdxId -> package
        
        spdx_packages = data.get("packages", [])
        for spdx_pkg in spdx_packages:
            spdx_id = spdx_pkg.get("SPDXID")
            name = spdx_pkg.get("name")
            version = spdx_pkg.get("versionInfo") or spdx_pkg.get("version") or "0.0.0"
            purl = spdx_pkg.get("externalRefs", [])
            
            purl_str = None
            for ref in purl:
                if ref.get("referenceType") == "purl":
                    purl_str = ref.get("referenceLocator")
                    
            lic_concluded = spdx_pkg.get("licenseConcluded") or spdx_pkg.get("licenseDeclared") or "Unknown"
            if lic_concluded == "NOASSERTION":
                lic_concluded = "Unknown"
                
            supplier = spdx_pkg.get("supplier") or spdx_pkg.get("originator") or "Unknown"
            # Strip Organization prefix
            supplier = re.sub(r"^(Organization:|Person:)\s*", "", supplier)
            
            checksums = spdx_pkg.get("checksums", [])
            hashes = {}
            for chk in checksums:
                alg = chk.get("algorithm", "").lower()
                hashes[alg] = chk.get("checksumValue", "")
                
            pkg = {
                "name": name,
                "version": version,
                "purl": purl_str,
                "supplier": supplier,
                "license": lic_concluded,
                "hashes": hashes,
                "external_refs": spdx_pkg.get("externalRefs", []),
                "depth": 1,
                "relationship_type": "Direct"
            }
            # Skip root application if it represents itself in spdx format
            if spdx_id == "SPDXRef-DOCUMENT" or name.lower() == app_name.lower():
                continue
                
            packages.append(pkg)
            pkg_map[spdx_id] = pkg

        # Parse relationships
        edges = []
        relationships = data.get("relationships", [])
        for rel in relationships:
            parent_id = rel.get("spdxElementId")
            child_id = rel.get("relatedSpdxElement")
            rel_type = rel.get("relationshipType")
            
            if rel_type in ["DEPENDS_ON", "DYNAMIC_LINK", "PREREQUISITE_FOR"]:
                parent_pkg = pkg_map.get(parent_id)
                child_pkg = pkg_map.get(child_id)
                
                # Check root mapping links
                if parent_id == "SPDXRef-DOCUMENT" and child_pkg:
                    edges.append((app_name, child_pkg["name"]))
                elif parent_pkg and child_pkg:
                    edges.append((parent_pkg["name"], child_pkg["name"]))
                    child_pkg["relationship_type"] = "Transitive"
                    child_pkg["depth"] = max(child_pkg["depth"], parent_pkg["depth"] + 1)

        # Fallback if no edges found
        if not edges and packages:
            for p in packages:
                edges.append((app_name, p["name"]))

        return app_name, packages, edges

    @staticmethod
    def _parse_csv(content: str, filename: str) -> Tuple[str, List[Dict[str, Any]], List[Tuple[str, str]]]:
        app_name = re.sub(r"\.csv$", "", filename, flags=re.I)
        packages = []
        edges = []
        
        f = io.StringIO(content)
        reader = csv.DictReader(f)
        
        for row in reader:
            name = row.get("package") or row.get("name") or row.get("PackageName")
            if not name:
                continue
                
            version = row.get("version") or row.get("Version") or "0.0.0"
            purl = row.get("purl") or row.get("PURL") or None
            supplier = row.get("supplier") or row.get("supplier_name") or row.get("Supplier") or "Unknown"
            lic = row.get("license") or row.get("License") or "Unknown"
            
            depth_str = row.get("depth") or row.get("Depth") or "1"
            depth = int(depth_str) if depth_str.isdigit() else 1
            
            rel_type = row.get("relationship_type") or row.get("RelationshipType") or ("Direct" if depth == 1 else "Transitive")
            parent = row.get("parent") or row.get("Parent") or None
            
            pkg = {
                "name": name,
                "version": version,
                "purl": purl,
                "supplier": supplier,
                "license": lic,
                "hashes": {},
                "external_refs": [],
                "depth": depth,
                "relationship_type": rel_type
            }
            packages.append(pkg)
            
            if parent:
                edges.append((parent, name))
            else:
                edges.append((app_name, name))
                
        return app_name, packages, edges
