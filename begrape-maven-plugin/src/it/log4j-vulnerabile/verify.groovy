// UN-02: la build fallisce e il report contiene Log4Shell critical su log4j-core
def log = new File(basedir, 'build.log').text
assert log.contains('CVE-2021-44228') : 'manca CVE-2021-44228 nel report'
assert log.readLines().any { it.contains('CVE-2021-44228') && it.contains('critical') && it.contains('log4j-core') }
assert log.contains('BeGrape: build fallita')

// rnf-05: il report contiene tutte le vulnerabilità che Grype trova a mano sulla stessa SBOM
def grype = System.getenv('BEGRAPE_PERCORSO_GRYPE') ?: 'grype'
def bom = new File(basedir, 'target/begrape/bom.json')
def p = [grype, "sbom:${bom.absolutePath}", '-o', 'json', '--by-cve'].execute()
def out = new StringBuilder(), err = new StringBuilder()
p.waitForProcessOutput(out, err)
assert p.exitValue() == 0 : "grype fallito: ${err}"
def attese = new groovy.json.JsonSlurper().parseText(out.toString()).matches
        .collect { it.vulnerability.id.toUpperCase() }.toSet()
assert !attese.isEmpty()
def mancanti = attese.findAll { !log.contains(it) }
assert mancanti.isEmpty() : "vulnerabilità di Grype assenti dal report: ${mancanti}"
println "rnf-05: ${attese.size()} vulnerabilità di Grype tutte presenti nel report"
return true
