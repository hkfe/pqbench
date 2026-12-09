module pqbench/interop/goserver

// Keep this equal to the toolchain's release: the go line selects the GODEBUG defaults
// (e.g. whether X25519MLKEM768 is offered), and an older line would test old defaults.
go 1.26
