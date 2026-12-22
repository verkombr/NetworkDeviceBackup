module github.com/verkombr/NetworkDeviceBackup/ndb

go 1.26.0

require (
	github.com/mattn/go-sqlite3 v1.14.55
	golang.org/x/crypto v0.62.0
	golang.org/x/term v0.49.0
)

require golang.org/x/sys v0.51.0 // indirect

// Espelhos oficiais no GitHub: a compilação não depende de proxy.golang.org.
replace (
	golang.org/x/crypto => github.com/golang/crypto v0.62.0
	golang.org/x/net => github.com/golang/net v0.65.0
	golang.org/x/sys => github.com/golang/sys v0.51.0
	golang.org/x/term => github.com/golang/term v0.49.0
	golang.org/x/text => github.com/golang/text v0.45.0
)
