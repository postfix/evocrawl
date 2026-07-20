import re
import os

files = [
    "tests/authvuln_families.rs", "tests/authvuln_jwt.rs", "tests/authvuln_massassign.rs",
    "tests/authvuln_oauth.rs", "tests/authvuln_output.rs", "tests/authvuln_session.rs",
    "tests/authz_matrix.rs", "tests/blind_oob.rs", "tests/blind_time.rs",
    "tests/bola_integration.rs", "tests/detect_integration.rs", "tests/evo_value_gate.rs",
    "tests/graphql_adapter.rs", "tests/idor_cli.rs", "tests/idor_integration.rs",
    "tests/inject_header_host.rs", "tests/inject_output.rs", "tests/inject_scaffold.rs",
    "tests/inject_traversal_redirect.rs", "tests/oast_scaffold.rs", "tests/openapi_adapter.rs",
    "tests/openapi_integration.rs", "tests/output_coverage.rs", "tests/protocol_output.rs",
    "tests/sarif_export.rs", "tests/soap_integration.rs", "tests/ssrf.rs",
    "tests/ws_integration.rs", "tests/xss_integration.rs", "tests/xxe_rfi.rs"
]

total_edits = 0

for file_path in files:
    with open(file_path, 'r') as f:
        lines = f.readlines()
    
    new_lines = []
    i = 0
    while i < len(lines):
        line = lines[i]
        new_lines.append(line)
        
        # Check if line contains soap_operations: (trimmed)
        if line.strip().startswith('soap_operations:'):
            # Check for #[cfg(feature = "proto")] on previous line
            has_cfg = False
            if i > 0 and ' #[cfg(feature = "proto")]' in lines[i-1]:
                has_cfg = True
            
            indent = line[:len(line) - len(line.lstrip())]
            
            # Decide V
            if 'Vec::new()' in line:
                v = "Vec::new()"
            else:
                v = "vec![]"
            
            if has_cfg:
                new_lines.append(f'{indent}#[cfg(feature = "proto")]\n')
                new_lines.append(f'{indent}grpcweb_endpoints: {v},\n')
                new_lines.append(f'{indent}#[cfg(feature = "proto")]\n')
                new_lines.append(f'{indent}asyncapi_channels: {v},\n')
            else:
                new_lines.append(f'{indent}grpcweb_endpoints: {v},\n')
                new_lines.append(f'{indent}asyncapi_channels: {v},\n')
            
            total_edits += 1
        i += 1
    
    with open(file_path, 'w') as f:
        f.writelines(new_lines)

print(f"Total edits: {total_edits}")
