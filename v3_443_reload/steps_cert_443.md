First, do the steps from v3_aks-monitor-demo-claude/steps.md

helm repo add jetstack https://charts.jetstack.io
helm repo update

helm install cert-manager jetstack/cert-manager \
  --namespace cert-manager \
  --create-namespace \
  --set installCRDs=true


kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: selfsigned-issuer
spec:
  selfSigned: {}
EOF


kubectl apply -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: demo-cert
  namespace: app-routing-system
spec:
  secretName: demo-tls
  issuerRef:
    name: selfsigned-issuer
    kind: ClusterIssuer
  dnsNames:
  - 52.224.30.23.nip.io
EOF



kubectl apply -f ingress-frontend-backend-data.yaml
kubectl apply -f monitor-setup.yaml
kubectl apply -f ingress-aks-monitor.yaml