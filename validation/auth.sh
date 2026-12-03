set -euo pipefail
cd bsf
python3 - <<'PY'
from pathlib import Path
p=Path('internal/sbi/oauth_internal_test.go')
s=p.read_text()
mark='token, signErr := jwt.NewWithClaims'
assert s.count(mark)==1
s=s.replace(mark,'if scope == "expired-fixture" { claims["scope"] = "nbsf-management"; claims["exp"] = time.Now().Add(-time.Minute).Unix() }; '+mark)
mark='valid := signed(issuer, bsf.NfId, scope, true)'
assert s.count(mark)==1
p.write_text(s.replace(mark,mark+'\n request(401, realm+`, error="invalid_token"`, signed(issuer, bsf.NfId, "expired-fixture", true))'))
PY
go test -count=1 -v -run '^TestManagementRouteOAuth$' ./internal/sbi
go test -count=1 -v -run '^TestStartRejectsMissingNRFCertificate$' ./pkg/service
