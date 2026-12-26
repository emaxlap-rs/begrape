import groovy.json.JsonSlurper

// UN-02, rf-03_02: la build fallisce e il report indica Log4Shell, critical, su log4j-core
def log = new File(basedir, 'build.log').getText('UTF-8')
assert log.contains('BeGrape: build fallita') : 'la build non è fallita per la soglia di BeGrape'

// solo le righe del report che vengono dallo scanner, non il riepilogo finale
def report = log.readLines().findAll { it.contains('origine=scanner') }
assert report.any { it.contains('CVE-2021-44228') && it.contains('critical') && it.contains('/log4j-core@2.14.1') } :
        'manca CVE-2021-44228 critical su log4j-core nel report'

// rnf-05: il report contiene tutte le vulnerabilità che Grype, eseguito a mano, trova sulla stessa SBOM
def grype = System.getenv('BEGRAPE_GRYPE_PATH') ?: 'grype'
def bom = new File(basedir, 'target/begrape/bom.json')
def process = [grype, "sbom:${bom.absolutePath}".toString(), '-o', 'json', '--by-cve'].execute()
def out = new StringBuilder(), err = new StringBuilder()
process.waitForProcessOutput(out, err)
assert process.exitValue() == 0 : "Grype eseguito a mano è fallito: ${err}"

// l'id si confronta così com'è: gli identificativi GHSA hanno la parte finale in minuscolo
def expected = new JsonSlurper().parseText(out.toString()).matches
        .collect { [id: it.vulnerability.id, component: "/${it.artifact.name}@${it.artifact.version}".toString()] }.toSet()
assert !expected.isEmpty() : 'Grype eseguito a mano non ha trovato vulnerabilità'
def missing = expected.findAll { v -> !report.any { it.contains(" ${v.id} ") && it.contains(v.component) } }
assert missing.isEmpty() : "vulnerabilità di Grype assenti dal report: ${missing}"

println "rnf-05: ${expected.size()} vulnerabilità di Grype, tutte presenti nel report"
return true
