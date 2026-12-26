// UN-02: con log4j-core 2.17.1 nessuna vulnerabilità ha gravità >= high e la build passa
def log = new File(basedir, 'build.log').getText('UTF-8')
def bom = new File(basedir, 'target/begrape/bom.json').getText('UTF-8')

// senza Grype il report sarebbe vuoto e la build passerebbe comunque: il test non dimostrerebbe nulla
assert log.contains('Scanner: Grype ') && !log.contains('Grype non disponibile') : 'la scansione con Grype non è stata eseguita'
assert bom.contains('log4j-core@2.17.1') : 'log4j-core 2.17.1 manca dalla SBOM analizzata'

assert log.contains('BeGrape: nessuna vulnerabilità con gravità ≥ high')
assert !log.contains('CVE-2021-44228')
return true
