# API coverage assessment

Baseline fork: 0c644d43601fa4b8e603526a99e4f04da84d2f4b. Workflow expansion source: [ITFlow master c85b4345](https://github.com/itflow-org/itflow/tree/c85b4345cca7aa938c55ee25c35e41faa781c7ce/api/v1), inspected 2026-12-04. The exact installed release has not been inspected; endpoint availability and RBAC must be confirmed before enabling writes.

| Area | Implemented | Deliberate exclusions |
| --- | --- | --- |
| Tickets | Read, create, update, resolve, close, reopen resolved | Closed tickets cannot reopen; destructive deletion |
| Ticket replies/time | Read, internal create/update with time worked, separate public reply tool | Client reply editing; archive/delete; status side effects bundled with replies |
| Quotes | Read, draft create/update, typed bulk items, authoritative total readback | Send, mark sent, accept, decline, convert, delete |
| Invoice | Read, draft create/update, typed bulk items, authoritative total readback | Send, mark sent, cancel, payment, delete |
| Quote/invoice items | Read, create/update on verified drafts | Deletion (previous policy); note that invoice lines can adjust stock |
| Asset documentation | Asset notes read/create; existing asset and document tools | Note archive/delete |
| Projects | Read/create/update/complete/reopen | Template application, archive/delete |
| Tasks | Read/create/update/complete/incomplete | Approval bypass, deletion |
| Knowledge base | Read, create/update unpublished agent-only drafts | Publishing, visibility/audience changes, archive/delete |
| Credentials and software keys | Disabled | All actions |

New writes require an explicit allowlist. Billing mutations use exact client and draft checks plus authoritative total readback; no POST retries. The preflight is not atomic with the upstream mutation. Some upstream custom hooks or assignment/mention operations may notify users; sandbox verification is mandatory.

Remaining API families include accounts, asset interfaces, calendars, categories, contact notes, contracts/contract hours, events, files, folders, network IPs, racks, revenues, services, tags, task approvals, technicians, ticket CCs, transfers, trips, recurring invoices/expenses/tickets. These are outside this workflow increment.

Native ITFlow OAuth and per-agent authorization are implemented; see ITFLOW-AUTH.md. Actual PHP bridge installation, agent key provisioning, real ITFlow compatibility and live ChatGPT OAuth linking remain deployment-time requirements.
