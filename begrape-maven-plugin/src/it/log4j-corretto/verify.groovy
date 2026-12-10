// con log4j-core 2.17.1 nessuna vulnerabilità >= high: la build passa
def log = new File(basedir, 'build.log').text
assert log.contains('BeGrape: nessuna vulnerabilità con gravità ≥ high')
assert !log.contains('CVE-2021-44228')
return true
