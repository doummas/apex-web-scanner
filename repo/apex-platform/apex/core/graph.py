"""Attack Surface Intelligence Graph."""
from __future__ import annotations
import hashlib, time
from typing import Any
from pydantic import BaseModel, Field

ASSET_TYPES = {"domain", "subdomain", "ip", "dns_record", "certificate", "service", "webapp", "api",
               "endpoint", "technology", "framework", "cms", "plugin", "theme", "source_file", "vulnerability",
               "cve", "finding", "script", "form"}


class Asset(BaseModel):
    id: str
    asset_type: str
    key: str
    parent_id: str | None = None
    discovery_source: str
    first_seen: float = Field(default_factory=time.time)
    last_seen: float = Field(default_factory=time.time)
    confidence: str = "medium"
    in_scope: bool = True
    attrs: dict[str, Any] = Field(default_factory=dict)
    technologies: list[str] = Field(default_factory=list)
    findings: list[str] = Field(default_factory=list)


class Relation(BaseModel):
    src: str
    dst: str
    rel: str
    source: str = ""


def asset_id(asset_type: str, key: str) -> str:
    return asset_type[:3] + "_" + hashlib.sha1(f"{asset_type}|{key}".encode()).hexdigest()[:12]


class AssetGraph:
    def __init__(self) -> None:
        self.assets: dict[str, Asset] = {}
        self.relations: dict[tuple[str, str, str], Relation] = {}

    def upsert(self, asset_type: str, key: str, *, source: str, parent: str | None = None,
               confidence: str = "medium", in_scope: bool = True, **attrs: Any) -> Asset:
        if asset_type not in ASSET_TYPES:
            raise ValueError(f"unknown asset type {asset_type}")
        aid = asset_id(asset_type, key)
        a = self.assets.get(aid)
        if a:
            a.last_seen = time.time()
            a.attrs.update({k: v for k, v in attrs.items() if v is not None})
            order = {"low": 0, "medium": 1, "high": 2}
            if order.get(confidence, 1) > order.get(a.confidence, 1):
                a.confidence = confidence
        else:
            a = Asset(id=aid, asset_type=asset_type, key=key, parent_id=parent, discovery_source=source,
                      confidence=confidence, in_scope=in_scope, attrs={k: v for k, v in attrs.items() if v is not None})
            self.assets[aid] = a
        if parent:
            self.relate(parent, aid, "contains", source)
        return a

    def relate(self, src: str, dst: str, rel: str, source: str = "") -> None:
        self.relations.setdefault((src, dst, rel), Relation(src=src, dst=dst, rel=rel, source=source))

    def attach_tech(self, asset_id_: str, tech: str) -> None:
        a = self.assets[asset_id_]
        if tech not in a.technologies:
            a.technologies.append(tech)

    def attach_finding(self, asset_key_or_id: str, finding_id: str) -> None:
        a = self.assets.get(asset_key_or_id) or next((x for x in self.assets.values() if x.key == asset_key_or_id), None)
        if a and finding_id not in a.findings:
            a.findings.append(finding_id)

    def find(self, asset_type: str, key: str) -> Asset | None:
        return self.assets.get(asset_id(asset_type, key))

    def to_json(self) -> dict:
        return {"nodes": [a.model_dump() for a in self.assets.values()],
                "edges": [r.model_dump() for r in self.relations.values()]}

    def diff(self, previous: "AssetGraph") -> dict:
        """Asset change tracking between two scans."""
        cur = {(a.asset_type, a.key) for a in self.assets.values()}
        prev = {(a.asset_type, a.key) for a in previous.assets.values()}
        return {"added": sorted(cur - prev), "removed": sorted(prev - cur)}

    @classmethod
    def from_json(cls, data: dict) -> "AssetGraph":
        g = cls()
        for n in data.get("nodes", []):
            a = Asset(**n)
            g.assets[a.id] = a
        for e in data.get("edges", []):
            r = Relation(**e)
            g.relations[(r.src, r.dst, r.rel)] = r
        return g
