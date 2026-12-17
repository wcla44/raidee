{{- define "raidlet.name" -}}raidlet{{- end -}}
{{- define "raidlet.labels" -}}
app.kubernetes.io/name: raidlet
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/part-of: raidee
{{- end -}}
{{- define "raidlet.selector" -}}
app.kubernetes.io/name: raidlet
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "raidlet.joinSecret" -}}{{ .Values.existingJoinSecret | default (printf "%s-join" .Release.Name) }}{{- end -}}

{{/* Règle de sortie vers un service in-cluster "svc.ns[.svc.cluster.local]:port" (ou URL). */}}
{{- define "raidlet.egressTo" -}}
{{- $hp := . -}}
{{- if contains "://" $hp }}{{ $u := urlParse $hp }}{{ $hp = $u.host }}{{ if not (contains ":" $hp) }}{{ $hp = printf "%s:%s" $hp (ternary "443" "80" (eq $u.scheme "https")) }}{{ end }}{{ end -}}
{{- $parts := splitList ":" $hp -}}
{{- $labels := splitList "." (first $parts) -}}
{{- if ge (len $labels) 2 }}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ index $labels 1 }}
  ports:
    - port: {{ last $parts | int }}
      protocol: TCP
{{- end }}
{{- end -}}

{{- define "raidlet.identitySecret" -}}{{ .Values.identity.existingSecret | default (printf "%s-identity" .Release.Name) }}{{- end -}}
