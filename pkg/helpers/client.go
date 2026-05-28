// Copyright Contributors to the Open Cluster Management project

package helpers

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	clientcmdapiv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	"sigs.k8s.io/yaml"
)

// GetAPIServer gets the api server url
func GetAPIServer(kubeClient kubernetes.Interface) (string, error) {
	config, err := getClusterInfoKubeConfig(kubeClient)
	if err != nil {
		return "", err
	}
	clusters := config.Clusters
	if len(clusters) != 1 {
		return "", fmt.Errorf("can not find the cluster in the cluster-info")
	}
	cluster := clusters[0].Cluster
	return cluster.Server, nil
}

// GetCACert returns the CA cert.
// First by looking in the cluster-info configmap of the kube-public ns and if not found,
// it secondly searches in the kube-root-ca.crt configmap of the kube-public ns and if
// also not found, it finally return empty value with no error.
func GetCACert(kubeClient kubernetes.Interface) ([]byte, error) {
	config, err := getClusterInfoKubeConfig(kubeClient)
	if err == nil {
		clusters := config.Clusters
		if len(clusters) != 1 {
			return nil, fmt.Errorf("can not find the cluster in the cluster-info")
		}
		cluster := clusters[0].Cluster
		return cluster.CertificateAuthorityData, nil
	}
	if errors.IsNotFound(err) {
		cm, err := kubeClient.CoreV1().ConfigMaps("kube-public").Get(context.TODO(), "kube-root-ca.crt", metav1.GetOptions{})
		if err == nil {
			return []byte(cm.Data["ca.crt"]), nil
		}
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return nil, err
}

// GetCACertWithChain returns the root CA certificate(s) for the cluster.
// Unlike GetCACert which may return a leaf serving cert, this function
// parses the cert bundle and filters to only return CA certificates
// (those with BasicConstraints CA:TRUE). If the bundle contains only
// leaf certs, it falls back to the kube-root-ca.crt ConfigMap, and
// ultimately to the original bytes for backward compatibility.
func GetCACertWithChain(kubeClient kubernetes.Interface) ([]byte, error) {
	raw, err := GetCACert(kubeClient)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}

	caCerts := filterCACertificates(raw)

	if len(caCerts) > 0 {
		return encodeCertificates(caCerts), nil
	}

	// The bundle contained only leaf certs. Try kube-root-ca.crt as a fallback.
	cm, err := kubeClient.CoreV1().ConfigMaps("kube-public").Get(
		context.TODO(), "kube-root-ca.crt", metav1.GetOptions{})
	if err == nil && len(cm.Data["ca.crt"]) > 0 {
		fallback := filterCACertificates([]byte(cm.Data["ca.crt"]))
		if len(fallback) > 0 {
			return encodeCertificates(fallback), nil
		}
	}

	// No CA certs found anywhere — return the original bytes for backward compatibility.
	return raw, nil
}

// filterCACertificates parses PEM-encoded cert data and returns only
// certificates that have BasicConstraints CA:TRUE.
func filterCACertificates(pemData []byte) []*x509.Certificate {
	var caCerts []*x509.Certificate
	rest := pemData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if cert.IsCA && cert.BasicConstraintsValid {
			caCerts = append(caCerts, cert)
		}
	}
	return caCerts
}

// encodeCertificates encodes x509 certificates back to PEM format.
func encodeCertificates(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: c.Raw,
		})...)
	}
	return out
}

func getClusterInfoKubeConfig(kubeClient kubernetes.Interface) (*clientcmdapiv1.Config, error) {
	cm, err := kubeClient.CoreV1().ConfigMaps("kube-public").Get(context.TODO(), "cluster-info", metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	config := &clientcmdapiv1.Config{}
	err = yaml.Unmarshal([]byte(cm.Data["kubeconfig"]), config)
	if err != nil {
		return nil, err
	}
	return config, nil
}
