"""Pinned CycloneDX algorithm vocabulary for the two Python hash suites."""

from dataclasses import dataclass

SPEC_VERSION = "1.7"
# Subset of https://cyclonedx.org/registry/cryptography/ used by the v1 suites.
REGISTRY_REVISION = "sha2-v1"
MAPPING_REVISION = "hashlib-v1"
_PROFILE = {
    "cbom-bench:registry": REGISTRY_REVISION,
    "cbom-bench:mapping": MAPPING_REVISION,
}


@dataclass(frozen=True)
class HashAsset:
    bits: int

    @property
    def name(self):
        return f"SHA-{self.bits}"

    @property
    def identifier(self):
        return f"sha{self.bits}"

    def component(self):
        return {
            "type": "cryptographic-asset",
            "name": self.name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "algorithmFamily": "SHA-2",
                    "parameterSetIdentifier": str(self.bits),
                    "primitive": "hash",
                    "cryptoFunctions": ["digest"],
                },
            },
        }


# Order determines the seeded decoy selection. Keep the v1 population fixed.
HASH_ASSETS = tuple(HashAsset(bits) for bits in (256, 384, 512))
HASH_IDS = tuple(asset.identifier for asset in HASH_ASSETS)
_ALIASES = {
    alias.lower(): asset
    for asset in HASH_ASSETS
    for alias in (asset.name, asset.identifier)
}


def normalize_hash(name):
    """Accept only exact v1 variants, excluding family and truncated names."""
    if isinstance(name, str) and name.isascii():
        asset = _ALIASES.get(name.lower())
        if asset is not None:
            return asset
    raise ValueError(f"unsupported or unresolved SHA-2 variant {name!r}")


def catalog():
    """Return a fresh asset inventory without claims or case information."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "version": 1,
        "properties": [
            {"name": key, "value": value} for key, value in _PROFILE.items()
        ],
        "components": [asset.component() for asset in HASH_ASSETS],
    }


def _component_asset(component):
    if (
        not isinstance(component, dict)
        or component.get("type") != "cryptographic-asset"
    ):
        raise ValueError("expected a cryptographic-asset component")
    props = component.get("cryptoProperties")
    if not isinstance(props, dict) or props.get("assetType") != "algorithm":
        raise ValueError("expected cryptoProperties.assetType algorithm")
    asset = normalize_hash(component.get("name"))
    # Optional descriptors must agree with the name. Reject unsupported
    # refinements rather than accidentally generating a different algorithm.
    details = props.get("algorithmProperties", {})
    if not isinstance(details, dict) or props.keys() - {
        "assetType",
        "algorithmProperties",
    }:
        raise ValueError(f"unsupported cryptoProperties for {asset.name}")
    expected = asset.component()["cryptoProperties"]["algorithmProperties"]
    for key, value in details.items():
        if key not in expected or value != expected[key]:
            raise ValueError(f"unsupported or inconsistent {key} for {asset.name}")
    return asset


def catalog_ids(document):
    """Read the fixed v1 generation profile, independent of component order."""
    if (
        not isinstance(document, dict)
        or document.get("bomFormat") != "CycloneDX"
        or document.get("specVersion") != SPEC_VERSION
        or not isinstance(document.get("components"), list)
    ):
        raise ValueError(f"expected CycloneDX {SPEC_VERSION} JSON with components")
    properties = document.get("properties", [])
    if not isinstance(properties, list):
        raise TypeError("invalid catalog properties")
    for item in properties:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise TypeError("invalid catalog property")
        key = item["name"]
        if key in _PROFILE and item.get("value") != _PROFILE[key]:
            raise ValueError(f"unsupported {key} revision")
    seen = set()
    for component in document["components"]:
        if isinstance(component, dict) and "components" in component:
            raise ValueError("expected a flat asset catalog")
        asset = _component_asset(component)
        if asset in seen:
            raise ValueError(f"duplicate algorithm {asset.name}")
        seen.add(asset)
    missing = [asset.name for asset in HASH_ASSETS if asset not in seen]
    if missing:
        raise ValueError("v1 catalog missing " + ", ".join(missing))
    return HASH_IDS
