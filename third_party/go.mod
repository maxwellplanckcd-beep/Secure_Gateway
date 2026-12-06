// This go.mod is a boundary marker, not a real module.
// third_party/ holds vendored reference material (specs, sources, a Go module cache, tools),
// none of which is Go code of this project. A go.mod here makes everything below it a
// separate module, so `go mod tidy`, `go build ./...` and `go test ./...` in the project
// root ignore it. Without it, the go tool treats module-cache folders such as
// go/modcache/.../camelcase@v1.0.0 as packages of the project and fails on the "@".
module thirdparty

go 1.26
