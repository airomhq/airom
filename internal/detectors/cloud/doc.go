// Package cloud detects AI declared in infrastructure and platform config:
// Terraform, CloudFormation, Azure ML job YAML, and MLflow MLmodel files.
//
// Rule packs cannot reach any of these — a rule runs on source languages, and
// these are configuration. The detectors claim the same names and providers
// the packs do, so an endpoint declared in Terraform and invoked from Python
// folds into one component.
//
// Everything is read from the file as written. A name built from a variable,
// a !Ref or an interpolation is not resolved and not claimed; the service it
// belongs to still is.
package cloud
