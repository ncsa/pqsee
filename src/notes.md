Command to count all files containing TLS PQC signatures:
```bash
zgrep -E 'mldsa44|mldsa65|mldsa87|falcon512|falcon1024|0x0807|0x0808|0x0809|0x080a|0x080b|2\.16\.840\.1\.101\.3\.4\.3\.1[7-9]|1\.3\.9999\.3\.[14]' $(find . -name '*.gz') | wc -l
```

Command to count all non-comment log entries:
```bash
zgrep -v '#' $(find . -name '*.gz') | wc -l
```

Command to extract SSH log entries containing PQC signatures:
```bash
zgrep -E 'mldsa-44-ecdsa-p256-sha256|mldsa-65-ecdsa-p256-sha256|mldsa-87-ecdsa-p384-sha384|ssh-mldsa44|ssh-mldsa65|ssh-mldsa87|ssh-falcon512|ssh-falcon1024|ssh-sphincs-shake256-128f-robust|ssh-sphincs-sha256-128f-robust' $(find . -name '*.gz') | tee ~/ssh-pqc-signatures.tsv
```

Command to print host key algorithms from extracted SSH PQC signatures TSV:
```bash
awk -v FS='\t' '{print $17}' ssh-pqc-signatures.tsv
```

Command to count total SSH PQC signatures from extracted TSV:
```bash
awk -v FS='\t' 'BEGIN {count=0;} {if ($17 ~ /mldsa|falcon|sphincs/) count+=1} END {print count}' ssh-pqc-signatures.tsv
```

Command to get counts of each unique SSH host key algorithm:
```bash
awk -v FS='\t' '{print $17}' ssh-pqc-signatures.tsv | sort | uniq -c
```

Command to summarize client IP prefixes (/16 level):
```bash
awk -v FS='\t' '{print $3}' ssh-pqc-signatures.tsv | cut -d'.' -f1,2 | sort | uniq -c | sort -nr | awk '{ print $2 "," $1}' | tee ssh-as-count.csv
```


Presubmission checklist
- Copy the distribution in table 1 to that data description in the text

- Check for all unhandled references (search for "?" mark)


- check for obviously wrong vocabulary and grammar errors

- Add the digital signature to the image

- Print and double check

- Fill in the implementation of protocols in Table 4

- Make sure acronyms are spelled out in the first time in Major sections.