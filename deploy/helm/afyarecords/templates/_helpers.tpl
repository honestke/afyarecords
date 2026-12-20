{{- define "afya.name" -}}{{ .Release.Name }}{{- end -}}

{{- define "afya.labels" -}}
app.kubernetes.io/name: afyarecords
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "afya.selector" -}}
app.kubernetes.io/name: afyarecords
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "afya.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{- define "afya.env" -}}
- name: AFYA_ENV
  value: production
- name: AFYA_OIDC_ISSUER
  value: {{ .Values.config.oidcIssuer | quote }}
- name: AFYA_OIDC_AUDIENCE
  value: {{ .Values.config.oidcAudience | quote }}
{{- with .Values.config.oidcJwksUrl }}
- name: AFYA_OIDC_JWKS_URL
  value: {{ . | quote }}
{{- end }}
- name: AFYA_PUBLIC_BASE_URL
  value: {{ .Values.config.publicBaseUrl | quote }}
- name: AFYA_S3_BUCKET
  value: {{ .Values.config.s3Bucket | quote }}
- name: AFYA_S3_REGION
  value: {{ .Values.config.s3Region | quote }}
{{- with .Values.config.s3Endpoint }}
- name: AFYA_S3_ENDPOINT
  value: {{ . | quote }}
{{- end }}
- name: AFYA_MAX_ATTACHMENT_BYTES
  value: {{ .Values.config.maxAttachmentBytes | quote }}
{{- end -}}

{{- define "afya.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "afya.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}
