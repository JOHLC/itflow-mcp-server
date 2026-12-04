# API coverage assessment

Baseline upstream commit: 0c644d43601fa4b8e603526a99e4f04da84d2f4b.

The original fork declared 38 API tools and two helpers, across 18 modules. The current ITFlow API is much broader. See [upstream source](https://github.com/itflow-org/itflow/tree/master/api/v1) and [current documentation](https://docs.itflow.org/api/overview). The live installed version has not been inspected by this audit.

| Area | Baseline | Priority |
| --- | --- | --- |
| Clients, contacts, assets, documents, locations | Partial read/write | Validate fields, add client filtering, notes and asset interfaces |
| Tickets | Read, create, resolve | High: updates, replies/internal notes, time worked, close/reopen, tasks |
| Quotes and quote items | Quote read only | High: draft create/update and line items; send/accept/convert separate |
| Invoices and invoice items | Read only | High: validate draft writes, line items, taxes; send separate |
| Expenses, payments, products | Read only | Medium: validated expense/payment recording and product updates |
| Projects and tasks | Missing | High: project/task reads and controlled writes |
| Knowledge base | Missing | Medium: article reads and draft editing |
| Contracts, recurring billing, recurring tickets | Missing | Medium: read first; controlled writes |
| Roles, portal invites, credentials, software keys | Not exposed or intentionally disabled | Excluded from initial release |

Additional upstream module families include accounts, calendars, categories, contact and asset notes, contract hours, events, files, folders, network IPs, racks, revenues, services, tags, task approvals, technicians, ticket CCs, transfers and trips.

Before adding a tool, verify the exact endpoint, field constraints, response contract, client scoping, role requirements and notification side effects against the installed release. Add mock tests and sandbox validation as appropriate. Do not use arbitrary endpoint execution or direct database writes. Do not add send/payment/acceptance operations without a separate approval design.
