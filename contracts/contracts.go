// Package contracts embeds the compiled BatchRegistry (ABI and bytecode from contracts/build.sh),
// so no run needs the Solidity compiler.
package contracts

import _ "embed"

//go:embed build/BatchRegistry.abi
var BatchRegistryABI string

//go:embed build/BatchRegistry.bin
var BatchRegistryBin string
