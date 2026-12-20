// Package service installs and removes lochnessd as a system service: a
// systemd unit on Linux (/etc/systemd/system/lochnessd.service) and a
// launchd daemon on macOS (/Library/LaunchDaemons/<Label>.plist). Both
// run lochnessd as root, restart it when it exits, and pass
// --socket-group lochness unless another group is given, so members of
// group lochness use the CLI without sudo (docs/install.md creates the
// group). Commands run through
// an injected runner and files are written under an injectable root, so
// tests check the generated files against golden copies and the commands
// in order. Not in the iOS graph: the OS starts and stops the extension.
//
// Layer: node adapter. Imports: platform/atomicfs, stdlib.
package service
