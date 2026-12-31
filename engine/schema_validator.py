"""
SpiderX OSS — Enterprise Schema.org Structured Data Validator.

Fixes v1 bugs & expands coverage cleanly:
  - Handles JSON-LD @graph children inheriting top-level @context properly
  - Handles list-valued @type (e.g. ["Restaurant", "LocalBusiness"]) without crashing
  - Validates Organization, LocalBusiness, Restaurant, FoodEstablishment, Menu,
    MenuSection, MenuItem, Service, CollectionPage, Product, Article/BlogPosting,
    FAQPage, BreadcrumbList, HowTo, VideoObject, SoftwareApplication/WebApplication
  - Flags self-serving AggregateRating spam risks & JSON-LD vs visible text drift
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from bs4 import BeautifulSoup


def _as_type_list(raw_type: Any) -> List[str]:
    if isinstance(raw_type, list):
        return [str(t).strip().removeprefix("https://schema.org/").removeprefix("http://schema.org/") for t in raw_type if isinstance(t, str) and t.strip()]
    if isinstance(raw_type, str) and raw_type.strip():
        return [raw_type.strip().removeprefix("https://schema.org/").removeprefix("http://schema.org/")]
    return []


def _local_id_resolver(payload: Any):
    """Scope-isolated, cycle-safe local `@id` resolver (zero network fetch; guards `@base` & compact IRIs)."""
    scopes: Dict[int, Dict[str, Optional[Dict[str, Any]]]] = {}
    has_base_ctx = False

    def _has_base(val: Any) -> bool:
        if isinstance(val, dict):
            return "@base" in val or any(_has_base(c) for c in val.values())
        return isinstance(val, list) and any(_has_base(c) for c in val)

    def _visit(val: Any, defs: Dict[str, Optional[Dict[str, Any]]], *, doc: bool = False) -> None:
        nonlocal has_base_ctx
        if isinstance(val, dict):
            has_base_ctx |= _has_base(val.get("@context"))
            scopes[id(val)] = defs
            nid = val.get("@id")
            if isinstance(nid, str) and nid and (set(val) - {"@id", "@context"}):
                if nid not in defs:
                    defs[nid] = val
                elif defs[nid] != val:
                    defs[nid] = None
            for k, c in val.items():
                if k in ("@context", "@value"):
                    continue
                if k == "@graph" and not (doc and set(val) <= {"@context", "@graph"}):
                    _visit(c, {})
                else:
                    _visit(c, defs)
        elif isinstance(val, list):
            for c in val:
                _visit(c, defs)

    _visit(payload, {}, doc=True)

    def _resolve(val: Any) -> Any:
        if isinstance(val, dict) and set(val) == {"@id"} and isinstance(val.get("@id"), str):
            nid = val["@id"]
            explicit = nid.startswith(("https://", "http://", "_:"))
            if (":" in nid and not explicit) or (has_base_ctx and not explicit):
                return val
            return scopes.get(id(val), {}).get(nid) or val
        return val

    return _resolve


_EU_ENERGY_CATS = {
    f"{ns}EUEnergyEfficiencyCategory{cat}"
    for ns in ("https://schema.org/", "http://schema.org/")
    for cat in ("A", "A1Plus", "A2Plus", "A3Plus", "B", "C", "D", "E", "F", "G")
}


class SchemaValidator:
    """Deep validation engine for JSON-LD structured data blocks."""

    _schema_vocab_lookup = None

    @classmethod
    def register_schema_vocab_lookup(cls, fn) -> None:
        """Register an optional cached Schema.org term lookup callback."""
        if fn is None or isinstance(fn, staticmethod):
            cls._schema_vocab_lookup = fn
        else:
            cls._schema_vocab_lookup = staticmethod(fn)

    def __init__(self, html: str, page_url: str = ""):
        self.html = html or ""
        self.page_url = page_url
        self.soup = BeautifulSoup(self.html, "html.parser")
        self._visible_text_lower = self._extract_visible_text().lower()

    def _extract_visible_text(self) -> str:
        clone = BeautifulSoup(self.html, "html.parser")
        for t in clone(["script", "style", "noscript", "svg"]):
            t.decompose()
        return clone.get_text(" ", strip=True)

    def validate(self) -> Dict[str, Any]:
        scripts = self.soup.find_all("script", attrs={"type": re.compile(r"application/ld\+json", re.I)})
        raw_blocks: List[Any] = []
        parse_errors: List[str] = []

        for idx, s in enumerate(scripts):
            content = (s.string or s.get_text() or "").strip()
            if not content:
                parse_errors.append(f"Empty JSON-LD <script> block at index {idx}.")
                continue
            if re.search(r"</script", content, re.I) or "<!--" in content:
                parse_errors.append(
                    f"Unsafe HTML breakout sequence ('</script' or '<!--') inside JSON-LD block #{idx} — escape as '<\\/script' or '\\u003c!--'."
                )
            for ph in ("[Business Name]", "[City]", "[State]", "[Phone]", "[Address]", "[Your", "[INSERT", "[URL]", "[Email]"):
                if ph.lower() in content.lower():
                    parse_errors.append(f"Unreplaced template placeholder '{ph}' inside JSON-LD block #{idx}.")
                    break
            if re.search(r"\b(?:REPLACE(?:_[A-Z0-9]+)*|TO\s+CONFIRM)\b", content):
                parse_errors.append(f"Unreplaced bare placeholder token (REPLACE/TO CONFIRM) inside JSON-LD block #{idx}.")
            try:
                def _reject_const(tok: str) -> Any:
                    raise ValueError(f"Non-standard JSON constant: {tok}")
                parsed = json.loads(content, parse_constant=_reject_const)
                if isinstance(parsed, list):
                    for sub in parsed:
                        raw_blocks.append(sub)
                elif isinstance(parsed, dict):
                    raw_blocks.append(parsed)
                else:
                    parse_errors.append(f"JSON-LD block #{idx} must be a JSON object or array.")
            except Exception as exc:
                parse_errors.append(f"Invalid JSON syntax in JSON-LD block #{idx}: {exc}")

        entities: List[Dict[str, Any]] = []
        for idx, block in enumerate(raw_blocks):
            if not isinstance(block, dict):
                continue
            root_ctx = block.get("@context")
            if "@graph" in block and isinstance(block["@graph"], list):
                for g_idx, g_item in enumerate(block["@graph"]):
                    if isinstance(g_item, dict):
                        entities.append(
                            {
                                "item": g_item,
                                "effective_context": g_item.get("@context") or root_ctx,
                                "label": f"Block #{idx} @graph[{g_idx}]",
                            }
                        )
            else:
                entities.append(
                    {
                        "item": block,
                        "effective_context": root_ctx,
                        "label": f"Block #{idx}",
                    }
                )

        found_types: List[str] = []
        validation_results: List[Dict[str, Any]] = []
        critical_count = len(parse_errors)
        warning_count = 0

        self._resolver = _local_id_resolver(raw_blocks)
        for ent in entities:
            res = self._validate_entity(ent["item"], ent["effective_context"], ent["label"], raw_blocks=raw_blocks)
            found_types.extend(res["types"])
            validation_results.append(res)
            critical_count += len(res["errors"])
            warning_count += len(res["warnings"])

        if not raw_blocks and not parse_errors:
            overall_status = "Missing"
            score = 0
        elif critical_count > 0:
            overall_status = "Errors Found"
            score = max(15, 100 - critical_count * 22 - warning_count * 6)
        elif warning_count > 0:
            overall_status = "Warnings Found"
            score = max(55, 100 - warning_count * 8)
        else:
            overall_status = "Valid & Rich-Result Eligible"
            score = 100

        return {
            "blocks_count": len(raw_blocks),
            "entities_count": len(entities),
            "types_found": sorted(set(found_types)),
            "overall_status": overall_status,
            "score": score,
            "parse_errors": parse_errors,
            "critical_errors": critical_count,
            "warnings": warning_count,
            "entities": validation_results,
            "rich_snippet_eligible": len(entities) > 0 and critical_count == 0,
        }

    def _validate_entity(self, item: Dict[str, Any], effective_context: Any, label: str, *, raw_blocks: Optional[List[Any]] = None) -> Dict[str, Any]:
        types = _as_type_list(item.get("@type"))
        primary_type = types[0] if types else "Unknown"
        errors: List[str] = []
        warnings: List[str] = []

        ctx_str = str(effective_context or "")
        if "schema.org" not in ctx_str:
            errors.append(f"{label}: Missing or invalid `@context` (must reference https://schema.org).")

        if not types:
            errors.append(f"{label}: Missing `@type` property.")

        for stype in types:
            low = stype.lower()
            # Retired / deprecated Google rich-result types (2023-2026 primary-source verified)
            _dep_map = {
                "vehicle": "Vehicle Listing rich result retired June 2025 — use Product if sold online.",
                "vehiclelisting": "Vehicle Listing rich result retired June 2025.",
                "claimreview": "Claim Review Search rich result retired June 2025 (Fact Check Explorer still reads it).",
                "estimatedsalary": "Estimated Salary rich result retired June 2025 — use JobPosting.baseSalary.",
                "learningvideo": "Learning Video rich result retired June 2025 — use generic VideoObject.",
                "courseinfo": "Course Info rich result retired June 2025 — use Course list (Course + ItemList).",
                "specialannouncement": "Special Announcement rich result deprecated July 31, 2025.",
                "practiceproblem": "Practice Problem rich result support removed January 2026.",
            }
            if low in _dep_map:
                errors.append(f"{stype}: {_dep_map[low]}")
            if low == "faqpage":
                warnings.append("FAQPage: Google fully retired FAQ rich results for all sites on May 7, 2026 (keep only if accurate; no SERP rich result).")
            if low == "howto":
                warnings.append("HowTo: Google retired HowTo rich results in September 2023 (no SERP rich result).")

            if low in ("article", "blogposting", "newsarticle"):
                for req in ("headline", "datePublished"):
                    if not item.get(req):
                        errors.append(f"{stype}: Missing required `{req}`.")
                if not item.get("author"):
                    errors.append(f"{stype}: Missing `author`.")
                if not item.get("image"):
                    warnings.append(f"{stype}: Missing `image` (recommended for Google Discover).")
                if not item.get("dateModified"):
                    warnings.append(f"{stype}: Missing `dateModified` freshness signal.")

            elif low == "product":
                if not item.get("name"):
                    errors.append("Product: Missing required `name`.")
                offers_val = item.get("offers")
                if not (offers_val or item.get("review") or item.get("aggregateRating")):
                    errors.append("Product: Requires at least one of `offers`, `review`, or `aggregateRating`.")
                if not item.get("image"):
                    warnings.append("Product: Missing `image`.")
                if not item.get("description"):
                    warnings.append("Product: Missing recommended `description`.")
                if offers_val:
                    resolve = getattr(self, "_resolver", lambda x: x)
                    olist = [resolve(o) for o in (offers_val if isinstance(offers_val, list) else [offers_val])]
                    first_o = next((o for o in olist if isinstance(o, dict)), {})
                    has_loyalty = bool(item.get("hasMemberProgram"))
                    for o in olist:
                        if not isinstance(o, dict):
                            errors.append("Product.offers: Each offer entry must be a JSON object.")
                            continue
                        ot = _as_type_list(o.get("@type"))
                        if "AggregateOffer" in ot:
                            warnings.append("Product.offers: Merchant listings require `@type: Offer`, not `AggregateOffer`.")
                        for fld in ("price", "priceCurrency", "availability"):
                            if not o.get(fld):
                                warnings.append(f"Offer: Missing recommended `{fld}`.")
                        ps_val = o.get("priceSpecification")
                        for spec in (ps_val if isinstance(ps_val, list) else ([ps_val] if isinstance(ps_val, dict) else [])):
                            rs = resolve(spec)
                            if isinstance(rs, dict) and "UnitPriceSpecification" in _as_type_list(rs.get("@type")) and rs.get("validForMemberTier"):
                                has_loyalty = True
                    ret_pol = item.get("hasMerchantReturnPolicy") or first_o.get("hasMerchantReturnPolicy")
                    if not ret_pol:
                        warnings.append("Product: Missing `hasMerchantReturnPolicy` (Merchant Center policy).")
                    else:
                        for rp in (ret_pol if isinstance(ret_pol, list) else ([ret_pol] if isinstance(ret_pol, dict) else [])):
                            rp_r = resolve(rp)
                            if isinstance(rp_r, dict):
                                for rf in ("applicableCountry", "returnPolicyCategory"):
                                    if rf not in rp_r:
                                        warnings.append(f"MerchantReturnPolicy: Missing required `{rf}`.")
                    ship_d = item.get("shippingDetails") or first_o.get("shippingDetails")
                    if not ship_d:
                        warnings.append("Product: Missing `shippingDetails` (Merchant Center policy).")
                    else:
                        for sd in (ship_d if isinstance(ship_d, list) else ([ship_d] if isinstance(ship_d, dict) else [])):
                            sd_r = resolve(sd)
                            if isinstance(sd_r, dict):
                                for sf in ("shippingDestination", "deliveryTime"):
                                    if sf not in sd_r:
                                        warnings.append(f"OfferShippingDetails: Missing required `{sf}`.")
                    if not has_loyalty:
                        warnings.append("Product: Optional `hasMemberProgram` or loyalty `validForMemberTier` adds visibility in Google Shopping.")
                if item.get("hasAdultConsideration") is not None and not isinstance(item.get("hasAdultConsideration"), (str, list)):
                    warnings.append("Product: `hasAdultConsideration` (May 2026) should be a valid Schema.org enum string/list.")
                # EU EPREL check info (non-blocking unless caller flags EU scope)
                has_eu_cert = False
                resolve = getattr(self, "_resolver", lambda x: x)
                certs = item.get("hasCertification")
                for c in (certs if isinstance(certs, list) else ([certs] if isinstance(certs, dict) else [])):
                    cr = resolve(c)
                    if isinstance(cr, dict) and "Certification" in _as_type_list(cr.get("@type")) and cr.get("name") == "EPREL" and str(cr.get("certificationIdentification") or "").strip():
                        has_eu_cert = True
                ecd = item.get("hasEnergyConsumptionDetails")
                for e in (ecd if isinstance(ecd, list) else ([ecd] if isinstance(ecd, dict) else [])):
                    er = resolve(e)
                    cats = er.get("hasEnergyEfficiencyCategory") if isinstance(er, dict) else None
                    cats_l = cats if isinstance(cats, list) else [cats]
                    if any((c.get("@id") if isinstance(c, dict) else c) in _EU_ENERGY_CATS for c in cats_l):
                        has_eu_cert = True
                if has_eu_cert:
                    warnings.append("Product: Valid EU energy-label markup detected (not verified against EPREL registry).")

            elif low in ("faqpage",):
                q_list = item.get("mainEntity")
                if not isinstance(q_list, list) or not q_list:
                    errors.append("FAQPage: Missing non-empty `mainEntity` array of Question items.")
                else:
                    unmatched_qs = 0
                    for idx, q in enumerate(q_list):
                        if not isinstance(q, dict):
                            continue
                        q_name = (q.get("name") or "").strip()
                        if not q_name:
                            errors.append(f"FAQPage question[{idx}]: Missing `name`.")
                        ans = (q.get("acceptedAnswer") or {}).get("text") if isinstance(q.get("acceptedAnswer"), dict) else ""
                        if not ans:
                            errors.append(f"FAQPage question[{idx}]: Missing `acceptedAnswer.text`.")
                        # Visible parity check: at least first 4 non-stop words of question in visible HTML
                        q_words = [w for w in re.findall(r"[a-z0-9]{3,}", q_name.lower())][:4]
                        if self._visible_text_lower and q_words and sum(1 for w in q_words if w in self._visible_text_lower) < max(1, len(q_words) // 2):
                            unmatched_qs += 1
                    if unmatched_qs > 0:
                        warnings.append(
                            f"FAQPage: {unmatched_qs} question(s) in JSON-LD were not matched cleanly in visible SSR body text."
                        )

            elif low == "breadcrumblist":
                els = item.get("itemListElement")
                if not isinstance(els, list) or not els:
                    errors.append("BreadcrumbList: Missing non-empty `itemListElement` list.")
                else:
                    for b_idx, el in enumerate(els):
                        if isinstance(el, dict) and "position" not in el:
                            errors.append(f"BreadcrumbList item[{b_idx}]: Missing integer `position`.")

            elif low in ("organization", "localbusiness", "restaurant", "foodestablishment", "cafeorcoffeeshop", "bakery", "professionalservice"):
                if not item.get("name"):
                    errors.append(f"{stype}: Missing required `name`.")
                if not item.get("url"):
                    warnings.append(f"{stype}: Missing `url`.")
                if low != "organization":
                    if not item.get("address"):
                        warnings.append(f"{stype}: Missing `address` (PostalAddress).")
                    if not item.get("telephone"):
                        warnings.append(f"{stype}: Missing `telephone` contact number.")
                if low in ("restaurant", "foodestablishment", "cafeorcoffeeshop", "bakery"):
                    if not (item.get("servesCuisine") or item.get("hasMenu") or item.get("menu")):
                        warnings.append(f"{stype}: Add `servesCuisine` and `hasMenu`/`menu` for richer local food visibility.")
                if item.get("aggregateRating"):
                    warnings.append(
                        f"{stype}: Contains self-serving `aggregateRating` on Organization/LocalBusiness — Google restricts Review rich snippets for self-serving entity ratings unless earned on Product/Service/third-party."
                    )

            elif low in ("menu", "menusection"):
                if not (item.get("hasMenuSection") or item.get("hasMenuItem") or item.get("name")):
                    warnings.append(f"{stype}: Should include `hasMenuSection` or `hasMenuItem` items.")

            elif low == "menuitem":
                if not item.get("name"):
                    errors.append("MenuItem: Missing `name`.")
                if not item.get("offers"):
                    warnings.append(f"MenuItem ({item.get('name', 'unnamed')}): Missing `offers.price` & `priceCurrency`.")

            elif low in ("service", "collectionpage"):
                if not item.get("name"):
                    warnings.append(f"{stype}: Missing `name`.")
                if low == "service" and not item.get("provider"):
                    warnings.append("Service: Recommended to link `provider` to Organization/@id.")

            elif low == "howto":
                if not item.get("name"):
                    errors.append("HowTo: Missing `name`.")
                if not isinstance(item.get("step"), list) or not item.get("step"):
                    errors.append("HowTo: Missing `step` array.")

            elif low == "videoobject":
                for req in ("name", "description", "thumbnailUrl", "uploadDate"):
                    if not item.get(req):
                        errors.append(f"VideoObject: Missing required `{req}`.")
                if not (item.get("contentUrl") or item.get("embedUrl")):
                    errors.append("VideoObject: Requires `contentUrl` or `embedUrl`.")

            elif low in ("softwareapplication", "webapplication"):
                if not item.get("name"):
                    errors.append(f"{stype}: Missing `name`.")
                if not item.get("applicationCategory"):
                    warnings.append(f"{stype}: Recommended `applicationCategory` & `operatingSystem`.")

        # Cross-check cached Schema.org vocabulary if an optional lookup callback is registered
        try:
            lookup_fn = self._schema_vocab_lookup
            if lookup_fn is not None:
                for stype in types:
                    meta = lookup_fn(stype) or {}
                    if meta.get("vocab_loaded") and not meta.get("is_valid_schema_type"):
                        warnings.append(f"{stype}: Type not recognized in latest cached Schema.org vocabulary.")
                    elif meta.get("superseded_by"):
                        warnings.append(f"{stype}: Superseded in Schema.org by `{meta['superseded_by']}`.")
        except Exception:
            pass

        return {
            "label": label,
            "type": primary_type,
            "types": types or ["Unknown"],
            "errors": errors,
            "warnings": warnings,
            "is_valid": len(errors) == 0,
        }
