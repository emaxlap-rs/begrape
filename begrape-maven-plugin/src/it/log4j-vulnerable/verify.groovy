import groovy.json.JsonSlurper

// UN-02, rf-03_02: la build fallisce e il report indica Log4Shell, critical, su log4j-core
def log = new File(basedir, 'build.log').getText('UTF-8')
assert log.contains('BeGrape: build fallita') : 'la build non è fallita per la soglia di BeGrape'
assert log.contains('Registro: http') : 'il registro non è stato consultato'

// righe del report che vengono dallo scanner: [gravità] id purl origine=scanner
def report = log.readLines().collect { it =~ /\[(\w+) *\] (\S+) (\S+) origine=scanner/ }.findAll { it.find() }
        .collect { [severity: it.group(1), id: it.group(2), purl: it.group(3)] }
def log4jCore = 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'
assert report.any { it.id == 'CVE-2021-44228' && it.severity == 'critical' && it.purl.split('\\?')[0] == log4jCore } :
        'manca CVE-2021-44228 critical su log4j-core nel report'

// rnf-05: stesse vulnerabilità di Grype eseguito a mano sulla stessa SBOM.
// Il percorso viene dalla stessa variabile letta dal plugin: maven-invoker non passa alle build di prova i -D esterni
def grype = System.getenv('BEGRAPE_GRYPE_PATH') ?: 'grype'
def bom = new File(basedir, 'target/begrape/bom.json')
def builder = new ProcessBuilder([grype, "sbom:${bom.absolutePath}".toString(), '-o', 'json', '--by-cve'])
// come fa il plugin: con questa variabile Grype terminerebbe con errore appena trova una vulnerabilità
builder.environment().put('GRYPE_FAIL_ON_SEVERITY', '')
def process = builder.start()
def out = new StringBuilder(), err = new StringBuilder()
process.waitForProcessOutput(out, err)
assert process.exitValue() == 0 : "Grype eseguito a mano è fallito: ${err}"

// l'id si confronta così com'è: gli identificativi GHSA hanno la parte finale in minuscolo
def expected = new JsonSlurper().parseText(out.toString()).matches
        .collect { [id: it.vulnerability.id, purl: it.artifact.purl] }.toSet()
def reported = report.collect { [id: it.id, purl: it.purl] }.toSet()
assert !expected.isEmpty() : 'Grype eseguito a mano non ha trovato vulnerabilità'
assert (expected - reported).isEmpty() : "vulnerabilità di Grype assenti dal report: ${expected - reported}"
assert (reported - expected).isEmpty() : "vulnerabilità nel report che Grype non trova: ${reported - expected}"

println "rnf-05: ${expected.size()} vulnerabilità, le stesse nel report e in Grype"
return true
