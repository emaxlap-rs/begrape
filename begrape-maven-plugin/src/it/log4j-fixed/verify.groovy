// UN-02: con log4j-core 2.17.1 nessuna vulnerabilità ha gravità >= high e la build passa
def log = new File(basedir, 'build.log').getText('UTF-8')
def bom = new File(basedir, 'target/begrape/bom.json').getText('UTF-8')

// senza Grype o senza registro la build potrebbe passare comunque: il test non dimostrerebbe nulla
assert log.contains('Scanner: Grype ') && !log.contains('Grype non disponibile') : 'la scansione con Grype non è stata eseguita'
assert log.contains('Registro: http') : 'il registro non è stato consultato'
assert bom.contains('pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1?') : 'log4j-core 2.17.1 manca dalla SBOM analizzata'

assert log.contains('BeGrape: nessuna vulnerabilità con gravità ≥ high')
// solo le righe del report: la CVE può comparire altrove nel log senza essere una vulnerabilità del progetto
assert !log.readLines().any { it.contains(' origine=') && it.contains(' CVE-2021-44228 ') } : 'CVE-2021-44228 è nel report'
return true
