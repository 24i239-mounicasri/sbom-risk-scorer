import pytest
from app.services.parsers import SBOMParser

def test_detect_format_cyclonedx():
    content = '{"bomFormat": "CycloneDX", "components": []}'
    assert SBOMParser.detect_format(content) == "CycloneDX"

def test_detect_format_spdx():
    content = '{"spdxVersion": "SPDX-2.3", "packages": []}'
    assert SBOMParser.detect_format(content) == "SPDX"

def test_detect_format_csv():
    content = "package,version,license,depth\nlodash,4.17.15,MIT,1\n"
    assert SBOMParser.detect_format(content) == "CSV"

def test_parse_cyclonedx_valid():
    content = """{
      "bomFormat": "CycloneDX",
      "specVersion": "1.4",
      "metadata": {
        "component": {
          "name": "Test Application",
          "version": "1.0.0",
          "bom-ref": "root-ref"
        }
      },
      "components": [
        {
          "name": "lodash",
          "version": "4.17.15",
          "purl": "pkg:npm/lodash@4.17.15",
          "licenses": [{"license": {"id": "MIT"}}],
          "bom-ref": "ref-lodash"
        }
      ],
      "dependencies": [
        {
          "ref": "root-ref",
          "dependsOn": ["ref-lodash"]
        }
      ]
    }"""
    app_name, packages, edges = SBOMParser.parse(content, "cdx.json")
    assert app_name == "Test Application"
    assert len(packages) == 1
    assert packages[0]["name"] == "lodash"
    assert packages[0]["license"] == "MIT"
    assert len(edges) == 1
    assert edges[0] == ("Test Application", "lodash")

def test_parse_spdx_valid():
    content = """{
      "name": "Test SPDX App",
      "spdxVersion": "SPDX-2.2",
      "packages": [
        {
          "name": "react",
          "versionInfo": "18.2.0",
          "SPDXID": "SPDXRef-react",
          "licenseConcluded": "MIT"
        }
      ],
      "relationships": [
        {
          "spdxElementId": "SPDXRef-DOCUMENT",
          "relatedSpdxElement": "SPDXRef-react",
          "relationshipType": "DEPENDS_ON"
        }
      ]
    }"""
    app_name, packages, edges = SBOMParser.parse(content, "spdx.json")
    assert app_name == "Test SPDX App"
    assert len(packages) == 1
    assert packages[0]["name"] == "react"
    assert packages[0]["license"] == "MIT"
    assert len(edges) == 1
    assert edges[0] == ("Test SPDX App", "react")

def test_parse_csv_valid():
    content = "package,version,license,depth,parent\nlodash,4.17.15,MIT,1,\nminimist,1.2.0,MIT,2,lodash\n"
    app_name, packages, edges = SBOMParser.parse(content, "dependencies.csv")
    assert app_name == "dependencies"
    assert len(packages) == 2
    assert packages[0]["name"] == "lodash"
    assert packages[1]["name"] == "minimist"
    assert len(edges) == 2
    assert edges[0] == ("dependencies", "lodash")
    assert edges[1] == ("lodash", "minimist")
