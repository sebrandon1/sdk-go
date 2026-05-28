package helpers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	clientcmdapiv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	"sigs.k8s.io/yaml"
)

func generateSelfSignedCA(cn string) ([]byte, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	return certPEM, key
}

func generateLeafCert(cn string, caKey *ecdsa.PrivateKey, caCertPEM []byte) []byte {
	caBlock, _ := pem.Decode(caCertPEM)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(90 * 24 * time.Hour),
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, caCert, &leafKey.PublicKey, caKey)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

func newClusterInfoConfigMap(caCertPEM []byte) *corev1.ConfigMap {
	kubeconfig := clientcmdapiv1.Config{
		Clusters: []clientcmdapiv1.NamedCluster{
			{
				Name: "cluster",
				Cluster: clientcmdapiv1.Cluster{
					Server:                   "https://api.example.com:6443",
					CertificateAuthorityData: caCertPEM,
				},
			},
		},
	}
	data, _ := yaml.Marshal(kubeconfig)
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-info", Namespace: "kube-public"},
		Data:       map[string]string{"kubeconfig": string(data)},
	}
}

func TestGetCACertWithChain_RootCA(t *testing.T) {
	caPEM, _ := generateSelfSignedCA("test-root-ca")
	cm := newClusterInfoConfigMap(caPEM)
	client := fake.NewSimpleClientset(cm)

	result, err := GetCACertWithChain(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	block, _ := pem.Decode(result)
	if block == nil {
		t.Fatal("expected PEM-encoded cert in result")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse result cert: %v", err)
	}
	if !cert.IsCA {
		t.Error("expected result to be a CA cert")
	}
	if cert.Subject.CommonName != "test-root-ca" {
		t.Errorf("expected CN=test-root-ca, got CN=%s", cert.Subject.CommonName)
	}
}

func TestGetCACertWithChain_LeafCertFallsBackToKubeRootCA(t *testing.T) {
	caPEM, caKey := generateSelfSignedCA("cluster-root-ca")
	leafPEM := generateLeafCert("api.example.com", caKey, caPEM)

	clusterInfoCM := newClusterInfoConfigMap(leafPEM)
	kubeRootCACM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "kube-public"},
		Data:       map[string]string{"ca.crt": string(caPEM)},
	}
	client := fake.NewSimpleClientset(clusterInfoCM, kubeRootCACM)

	result, err := GetCACertWithChain(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	block, _ := pem.Decode(result)
	if block == nil {
		t.Fatal("expected PEM-encoded cert in result")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse result cert: %v", err)
	}
	if !cert.IsCA {
		t.Error("expected result to be a CA cert, got leaf")
	}
	if cert.Subject.CommonName != "cluster-root-ca" {
		t.Errorf("expected CN=cluster-root-ca, got CN=%s", cert.Subject.CommonName)
	}
}

func TestGetCACertWithChain_BundleWithBothLeafAndRoot(t *testing.T) {
	caPEM, caKey := generateSelfSignedCA("bundle-root-ca")
	leafPEM := generateLeafCert("api.example.com", caKey, caPEM)

	bundlePEM := append(leafPEM, caPEM...)
	cm := newClusterInfoConfigMap(bundlePEM)
	client := fake.NewSimpleClientset(cm)

	result, err := GetCACertWithChain(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should return only the CA cert, not the leaf
	rest := result
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, _ := x509.ParseCertificate(block.Bytes)
		certs = append(certs, cert)
	}

	if len(certs) != 1 {
		t.Fatalf("expected 1 CA cert, got %d", len(certs))
	}
	if !certs[0].IsCA {
		t.Error("expected the returned cert to be a CA")
	}
	if certs[0].Subject.CommonName != "bundle-root-ca" {
		t.Errorf("expected CN=bundle-root-ca, got CN=%s", certs[0].Subject.CommonName)
	}
}

func TestGetCACertWithChain_LeafOnlyNoFallback(t *testing.T) {
	_, caKey := generateSelfSignedCA("ephemeral-ca")
	caPEM, _ := generateSelfSignedCA("ephemeral-ca")
	leafPEM := generateLeafCert("api.example.com", caKey, caPEM)

	// Only cluster-info with leaf cert, no kube-root-ca.crt
	cm := newClusterInfoConfigMap(leafPEM)
	client := fake.NewSimpleClientset(cm)

	result, err := GetCACertWithChain(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should fall back to the original bytes since no CA is available
	if len(result) == 0 {
		t.Error("expected non-empty result (backward compat fallback)")
	}
}

func TestGetCACertWithChain_NothingAvailable(t *testing.T) {
	client := fake.NewSimpleClientset()

	result, err := GetCACertWithChain(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result != nil {
		t.Errorf("expected nil result, got %d bytes", len(result))
	}
}

func TestFilterCACertificates(t *testing.T) {
	caPEM, caKey := generateSelfSignedCA("filter-test-ca")
	leafPEM := generateLeafCert("api.example.com", caKey, caPEM)

	t.Run("only CA certs returned", func(t *testing.T) {
		bundle := append(leafPEM, caPEM...)
		certs := filterCACertificates(bundle)
		if len(certs) != 1 {
			t.Fatalf("expected 1 CA cert, got %d", len(certs))
		}
		if certs[0].Subject.CommonName != "filter-test-ca" {
			t.Errorf("expected CN=filter-test-ca, got CN=%s", certs[0].Subject.CommonName)
		}
	})

	t.Run("empty input", func(t *testing.T) {
		certs := filterCACertificates([]byte{})
		if len(certs) != 0 {
			t.Errorf("expected 0 certs, got %d", len(certs))
		}
	})

	t.Run("leaf only", func(t *testing.T) {
		certs := filterCACertificates(leafPEM)
		if len(certs) != 0 {
			t.Errorf("expected 0 CA certs from leaf-only input, got %d", len(certs))
		}
	})
}
