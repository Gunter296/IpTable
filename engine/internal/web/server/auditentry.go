package server

import "itablev2/engine/internal/web/audit"

// auditEntry hợp nhất thông tin route, principal và ghi đè của handler thành audit.Entry.
func auditEntry(action, object, result, ip string, ai *AuditInfo, p *Principal) audit.Entry {
	e := audit.Entry{Action: action, Object: object, Result: result, IP: ip, Detail: ai.Detail}
	if p != nil {
		e.Actor, e.Role = p.Username, p.Role.String()
	}
	if ai.Actor != "" {
		e.Actor = ai.Actor
	}
	if ai.Role != "" {
		e.Role = ai.Role
	}
	return e
}
