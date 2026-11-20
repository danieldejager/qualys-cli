# Check against Qualys API Collection v4.0

Source: the Postman documenter page [Qualys API Collection v 4.0](https://documenter.getpostman.com/view/7159960/SVzw51A9), read as collection JSON from `https://documenter.gw.postman.com/api/collections/7159960/SVzw51A9?segregateAuth=true&versionTag=latest`.

The collection name is "Qualys API Collection v 4.0". Its changelog stops at 28 August 2019. It says the parameters in each folder are a subset, and that the full parameter lists live in the Qualys API user guides. It contains no sample XML response. Fixtures in `src/testdata/` stay synthetic. JSON keys still follow the current parsers and can change if a real body uses different child names.

No request was sent to Qualys.

## Endpoints

| CLI use | Collection | Result |
| --- | --- | --- |
| `POST /api/2.0/fo/knowledge_base/vuln/` for configure, kb, CVE resolution and the severity fallback | Same path, with the trailing slash, on the "Test KnowledgeBase Access" and "Knowledge base, list QIDs" examples. One later example omits the slash (`/knowledge_base/vuln`). | Kept the trailing slash. It matches the test-access and QID examples. |
| `POST /api/2.0/fo/asset/host/vm/detection/` for host lists and `hosts --status` | Same path, with the trailing slash, on the Host List Detection examples. | Match. |

## Knowledge Base parameters

| What the CLI sends | Collection | Result |
| --- | --- | --- |
| `action=list` | Required. Value `list` means download. | Match. |
| `details=All` for `qualys kb` | "Knowledge base, list QIDs 82054,82024 (example)" sends `details=All` and `ids=82054,82024`. | Match. |
| `details=Basic` for a CVE lookup and for the severity fallback | `details` is a real parameter. The collection's examples use `All`. | Kept `Basic` for the smaller lookups. The collection does not forbid it. |
| `ids=<QIDs>` | Confirmed, comma-separated QIDs. | Match. |
| Connection test `action=list&ids=1` | The collection's access test uses `details=All` and two real QIDs, plus optional `echo_request=1`. | Left the probe as `ids=1`. It uses the same action and parameter. It does not download a full QID record. |
| `cve=<CVE>` | The word `cve` does not appear in this collection. | Kept. The collection is from 2019. The CLI's CVE lookup is newer than that. It is not confirmed here. |
| Header `X-Requested-With: qualys-cli` | The collection sends `X-Requested-With: QualysPostman`. The header is present; the value is the client name. | Kept `qualys-cli`. |

## Host List Detection parameters

| What the CLI sends | Collection | Result |
| --- | --- | --- |
| `action=list` | Required. | Match. |
| `qids` | Documented: one or more QIDs, comma-separated, ranges with a dash. The enabled examples filter with host `ids` instead. | Match for the parameter. The CLI still accepts single QIDs, not a dash range. |
| `status` | Documented values: New, Active, Re-Opened, Fixed, comma-separated. Default when omitted: New, Active, Re-Opened. The enabled example writes `New, Active, Re-Opened` with a space after each comma. | Match for the values. The CLI sends them without spaces (`New,Active,Re-Opened`). The description only requires a comma-separated list. |
| `truncation_limit` | Used in the pagination examples (value 25). | Match. The CLI default remains 1000, capped at 10000. |
| `id_min` | The pagination examples send `id_min` for the next page. | Match. |
| `ips` | Documented on the same request. | Match. |
| `ids` | Documented as host ids. The examples use a range such as `190-400`. | Match for the parameter. The CLI already allows digits, commas and dashes. |
| `output_format` | Enabled examples set `XML`. The description says XML is the default, and that `CSV` and `CSV_NO_METADATA` are the other values. One example asks for CSV. | **Changed.** Every Host List Detection request now sends `output_format=XML`, including `qualys hosts` lists. `hosts --status` already sent it. |
| `severities` | Documented: one or more levels, comma-separated, a dash for a range. | Match for `hosts --status`. The CLI sends a comma list of 1 to 5, not a dash range. |
| `show_reopened_info` | Description: when omitted, reopened info is not included. `show_reopened_info=1` adds the first and last reopened date and times reopened. The sample value in the form is `0` and the field is disabled. | Kept `1` on `hosts --status`. That is the value the description says to send when the dates are needed. |
| `show_results` | Description: results are included unless `show_results=0`. | Kept `0` on `hosts --status` only. The list view does not read results, but the collection's enabled examples leave the parameter off, so the list request does too. |
| `use_tags` | On the Host List Detection examples under "Export New, Active, Re-Open Vulnerability Data using HLD" (and the Fixed and pagination copies). Description: `0` selects hosts by IP or asset group (the default); `1` selects hosts by asset tags. The sample value is `1` and the field is disabled in the form. | **Match.** `qualys hosts --tag` sends `use_tags=1`. Requests without `--tag` omit it. |
| `tag_set_by` | Same Host List Detection examples. Description: `id` (the default) or `name`. The sample value is `name`. | **Match.** The CLI sends `tag_set_by=name` because `--tag` takes names. |
| `tag_include_selector` | Same examples. Description: `any` (the default) includes hosts that match at least one selected tag; `all` includes hosts that match every selected tag. The sample value is `any`. | **Match.** `--tag-match any` (the default) and `--tag-match all` send that value. |
| `tag_set_include` | Same examples. Description: tag names or IDs, comma separated, of the tags a host must match. | **Match.** The CLI joins the `--tag` names with commas. |
| `tag_exclude_selector`, `tag_set_exclude`, `show_tags` | Present on the same examples. The CLI does not send them. | Unchanged. Not used. |

## XML fields

The collection lists some detection field names as optional form keys, with descriptions. It never shows a response document, so the parser was not rewritten and the synthetic fixtures were not replaced.

| Parser field | In the collection | Result |
| --- | --- | --- |
| `LAST_SCAN_DATETIME` | Yes. "The date and time of the most recent vulnerability scan of the asset." | Kept. |
| `LAST_VM_SCANNED_DATE` | Yes. Fallback when `LAST_SCAN_DATETIME` is empty. | Kept. |
| `FIRST_FOUND_DATETIME` | Yes. | Kept. |
| `LAST_FOUND_DATETIME` | Yes. | Kept. |
| `LAST_FIXED_DATETIME` | Yes. "The date/time when the vulnerability was verified fixed by a scan." | Kept. |
| `LAST_REOPENED_DATETIME` | The name is not in the collection. `show_reopened_info=1` is described as adding "first/last reopened date, times reopened" without element names. | Kept the current element. A blank reopened date on a real body would mean the child name differs. |
| `QID`, `TYPE`, `SEVERITY`, `STATUS`, `TIMES_FOUND`, `IP`, `DNS`, `NETBIOS`, `OS`, `ID`, `TRACKING_METHOD`, `WARNING`/`URL` | Not present as response elements. | Unchanged. |
| Knowledge Base `QID`, `TITLE`, `SEVERITY_LEVEL`, `VULN_TYPE`, `CVE_LIST`, `DIAGNOSIS`, `CONSEQUENCE`, `SOLUTION`, `PCI_FLAG`, `SIMPLE_RETURN` | Not present. | Unchanged. |

## Open patchable findings

`qualys findings` uses the same two paths. It was not part of the original collection check.

| What the CLI sends | Where it is documented | Result |
| --- | --- | --- |
| Host List Detection `action=list`, `status=New,Active,Re-Opened`, `output_format=XML`, `truncation_limit`, optional `ips`, optional tag parameters | Already matched above. `ips` is the IPv4 form of `--host`. | Same parameters. No `qids`, so the response is every open detection on the selected hosts. |
| Host List Detection `ipv6` | Current Host List Detection host filters. Not in this 2019 collection. | Sent for an IPv6 `--host` only when `--tag` is absent. With a tag, the address is matched on the returned hosts, because the current guide says `ipv6` rejects other target filters. |
| KnowledgeBase `is_patchable=1` with `details=All` and `ids` | Current KnowledgeBase Download API: 1 returns vulnerabilities that have a patch. Not in this 2019 collection. | Sent in batches of at most 100 QIDs. A finding is kept only when the record's `PATCHABLE` element is 1. |
| Reboot required | Not on either API. | Not requested and not inferred from `SOLUTION`. |

## What changed in the code

Host List Detection requests from `qualys hosts` now include `output_format=XML`, the same way `qualys hosts --status` already did. `qualys hosts --tag` sends `use_tags=1`, `tag_set_by=name`, `tag_include_selector` (`any` or `all`) and `tag_set_include`. Comments in `src/kb.rs` and `src/hosts.rs` point here. The fixtures are still synthetic.
