# Deployment Guide (AWS EC2, Docker, Kubernetes, Helm, Jenkins, Ansible, HTTPS)

## 1. Provision Infrastructure with Terraform (Optional)
```bash
cd infrastructure/terraform
terraform init
terraform apply -var="db_password=<STRONG_PW>" -var="admin_cidr=<YOUR_IP>/32"
```

## 2. Prepare EC2 Host with Ansible
Update `infrastructure/ansible/inventory.ini`, then run:
```bash
ansible-playbook -i infrastructure/ansible/inventory.ini infrastructure/ansible/deploy.yml
```

## 3. Production Docker Compose
```bash
cp .env.example .env  # configure production secrets & PostgreSQL credentials
docker compose -f docker-compose.prod.yml up -d
```

## 4. Kubernetes & Helm Deployment
```bash
kubectl apply -f infrastructure/kubernetes/00-namespace.yaml
# Provision cloud-iam-secrets securely (never commit real secrets)
helm upgrade --install cloud-iam-analyzer ./infrastructure/helm/cloud-iam-analyzer \
  --namespace cloud-iam-analyzer --create-namespace \
  --values ./infrastructure/helm/cloud-iam-analyzer/values-prod.yaml
```

## 5. Jenkins CI/CD Pipeline
Configure Jenkins credentials `aws-ecr-registry-url` and `aws-deploy-creds`, and point a Pipeline job to `jenkins/Jenkinsfile` (14 stages including SAST, SCA, Trivy, ECR push, Helm deploy, health check, and rollback).

## 6. Custom Domain & HTTPS
1. Point DNS `A` record (`iam.example.com`) to your ALB or EC2 IP (or Ingress LoadBalancer).
2. On EC2 with Nginx + Let's Encrypt:
   ```bash
   sudo certbot --nginx -d iam.example.com -m ops@example.com
   sudo systemctl enable --now certbot.timer
   ```
3. Uncomment the TLS `443` server block in `nginx/nginx.conf` and reload Nginx (`nginx -t && systemctl reload nginx`).
4. On AWS ALB / EKS Ingress, attach an ACM certificate or cert-manager `ClusterIssuer`.
