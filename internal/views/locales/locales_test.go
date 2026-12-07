package locales

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

var expectedBitLockerKeys = []string{
	"bitlocker",
	"bitlocker_encrypted",
	"bitlocker_unencrypted",
	"bitlocker_unknown",
	"bitlocker_unsupported",
	"bitlocker_title",
	"bitlocker_description",
	"bitlocker_key_id",
	"bitlocker_recovery_password",
	"bitlocker_active",
	"bitlocker_rotated",
	"bitlocker_reveal",
	"bitlocker_copy",
	"bitlocker_copied",
	"bitlocker_force_escrow",
	"bitlocker_force_escrow_requested",
	"bitlocker_force_escrow_failed",
	"bitlocker_history",
	"bitlocker_no_keys",
	"bitlocker_modal_title",
	"bitlocker_modal_desc",
	"bitlocker_reason_label",
	"bitlocker_reason_placeholder",
	"bitlocker_escrowed_at",
}

func TestLocales_BitLockerKeysComplete(t *testing.T) {
	locales := []string{"en", "ca", "de", "es", "fr", "no", "pt"}

	for _, loc := range locales {
		t.Run(loc, func(t *testing.T) {
			path := filepath.Join(".", loc+".yaml")
			data, err := os.ReadFile(path)
			require.NoError(t, err, "failed to read locale file %s", path)

			var raw map[string]interface{}
			err = yaml.Unmarshal(data, &raw)
			require.NoError(t, err, "failed to parse YAML for %s", path)

			// The root key is the locale name
			var rootMap map[string]interface{}
			for _, v := range raw {
				if m, ok := v.(map[string]interface{}); ok {
					rootMap = m
					break
				}
			}
			require.NotNil(t, rootMap, "root map not found in %s", path)

			inv, ok := rootMap["inventory"].(map[string]interface{})
			require.True(t, ok, "inventory section missing in %s", path)

			disks, ok := inv["logical_disk"].(map[string]interface{})
			require.True(t, ok, "logical_disk section missing in %s", path)

			for _, expectedKey := range expectedBitLockerKeys {
				val, exists := disks[expectedKey]
				assert.True(t, exists, "missing key %s in %s.yaml", expectedKey, loc)
				if exists {
					s, isStr := val.(string)
					assert.True(t, isStr, "key %s in %s.yaml is not string", expectedKey, loc)
					assert.NotEmpty(t, s, "key %s in %s.yaml has empty translation", expectedKey, loc)
				}
			}
		})
	}
}

var expectedPackagesKeys = []string{
	"title",
	"description",
	"upload_icon",
	"icon_preview",
	"icon_invalid_format",
	"icon_too_large",
	"new",
	"edit",
	"delete",
	"confirm_delete",
	"name",
	"category",
	"package_type",
	"source_type",
	"execution_context",
	"status",
	"upload",
	"https",
	"enabled",
	"disabled",
	"download",
	"version",
	"icon",
	"file",
	"source_url",
	"silent_args",
	"checksum",
	"no_packages",
	"platform",
	"all_types",
	"create_deployment_profile",
	"assign",
	"assign_action",
	"delete_blocked",
	"invalid_package_id",
	"invalid_profile_id",
	"assign_failed",
	"assign_unsupported",
}

func TestLocales_PackagesKeysComplete(t *testing.T) {
	locales := []string{"en", "ca", "de", "es", "fr", "no", "pt"}

	for _, loc := range locales {
		t.Run(loc, func(t *testing.T) {
			path := filepath.Join(".", loc+".yaml")
			data, err := os.ReadFile(path)
			require.NoError(t, err, "failed to read locale file %s", path)

			var raw map[string]interface{}
			err = yaml.Unmarshal(data, &raw)
			require.NoError(t, err, "failed to parse YAML for %s", path)

			var rootMap map[string]interface{}
			for _, v := range raw {
				if m, ok := v.(map[string]interface{}); ok {
					rootMap = m
					break
				}
			}
			require.NotNil(t, rootMap, "root map not found in %s", path)

			pkgs, ok := rootMap["packages"].(map[string]interface{})
			require.True(t, ok, "packages section missing in %s", path)

			for _, expectedKey := range expectedPackagesKeys {
				val, exists := pkgs[expectedKey]
				assert.True(t, exists, "missing key %s in %s.yaml", expectedKey, loc)
				if exists {
					s, isStr := val.(string)
					assert.True(t, isStr, "key %s in %s.yaml is not string", expectedKey, loc)
					assert.NotEmpty(t, s, "key %s in %s.yaml has empty translation", expectedKey, loc)
				}
			}
		})
	}
}

var expectedSoftwareTabKeys = []string{
	"packages",
	"inventory",
	"deploy",
}

func TestLocales_SoftwareTabKeysComplete(t *testing.T) {
	locales := []string{"en", "ca", "de", "es", "fr", "no", "pt"}

	for _, loc := range locales {
		t.Run(loc, func(t *testing.T) {
			path := filepath.Join(".", loc+".yaml")
			data, err := os.ReadFile(path)
			require.NoError(t, err, "failed to read locale file %s", path)

			var raw map[string]interface{}
			err = yaml.Unmarshal(data, &raw)
			require.NoError(t, err, "failed to parse YAML for %s", path)

			var rootMap map[string]interface{}
			for _, v := range raw {
				if m, ok := v.(map[string]interface{}); ok {
					rootMap = m
					break
				}
			}
			require.NotNil(t, rootMap, "root map not found in %s", path)

			software, ok := rootMap["software"].(map[string]interface{})
			require.True(t, ok, "software section missing in %s", path)

			tabs, ok := software["tabs"].(map[string]interface{})
			require.True(t, ok, "software.tabs section missing in %s", path)

			for _, expectedKey := range expectedSoftwareTabKeys {
				val, exists := tabs[expectedKey]
				assert.True(t, exists, "missing key %s in %s.yaml", expectedKey, loc)
				if exists {
					s, isStr := val.(string)
					assert.True(t, isStr, "key %s in %s.yaml is not string", expectedKey, loc)
					assert.NotEmpty(t, s, "key %s in %s.yaml has empty translation", expectedKey, loc)
				}
			}
		})
	}
}

var expectedCatalogAudienceKeys = []string{
	"audience_title", "audience_help", "audience_all", "audience_selected", "audience_none",
	"audience_zip_required", "audience_uninstall_note",
	"err_audience_required", "err_recipients_empty", "err_recipient_invalid",
	"err_audience_global", "err_zip_audience", "err_exe_profile",
}

func packagesSection(t *testing.T, loc string) map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(".", loc+".yaml"))
	require.NoError(t, err)
	var raw map[string]interface{}
	require.NoError(t, yaml.Unmarshal(data, &raw))
	for _, v := range raw {
		if m, ok := v.(map[string]interface{}); ok {
			if pkgs, ok := m["packages"].(map[string]interface{}); ok {
				return pkgs
			}
		}
	}
	require.FailNow(t, "packages section missing in "+loc)
	return nil
}

// Every Software Catalog audience and validation key that the English file defines must be
// translated in all seven languages, including the keys of the explicit audience rules.
func TestLocales_CatalogAudienceKeysCompleteInSevenLanguages(t *testing.T) {
	english := packagesSection(t, "en")
	required := append([]string{}, expectedCatalogAudienceKeys...)
	for key := range english {
		if strings.HasPrefix(key, "audience_") || strings.HasPrefix(key, "err_") || strings.HasPrefix(key, "self_service") {
			required = append(required, key)
		}
	}
	for _, loc := range []string{"en", "ca", "de", "es", "fr", "no", "pt"} {
		t.Run(loc, func(t *testing.T) {
			pkgs := packagesSection(t, loc)
			for _, key := range required {
				val, ok := pkgs[key].(string)
				assert.True(t, ok, "missing key packages.%s in %s.yaml", key, loc)
				assert.NotEmpty(t, val, "empty packages.%s in %s.yaml", key, loc)
			}
		})
	}
}

var expectedCatalogUXKeys = []string{
	"err_exe_profile", "go_to_profiles", "profile_not_assigned",
	"requires_profile", "requires_profile_hint", "silent_args_winget_note",
	"err_exe_profile_create", "silent_args_advanced",
}

// The profile links, the "Requires a profile" badge and the Winget silent-arguments note
// must exist in all seven languages, and the EXE message must not leak the task type.
func TestLocales_CatalogUXKeysCompleteInSevenLanguages(t *testing.T) {
	for _, loc := range []string{"en", "ca", "de", "es", "fr", "no", "pt"} {
		t.Run(loc, func(t *testing.T) {
			pkgs := packagesSection(t, loc)
			for _, key := range expectedCatalogUXKeys {
				val, ok := pkgs[key].(string)
				assert.True(t, ok, "missing key packages.%s in %s.yaml", key, loc)
				assert.NotEmpty(t, val, "empty packages.%s in %s.yaml", key, loc)
				assert.NotContains(t, val, "exe_install", "packages.%s in %s.yaml shows the internal task type", key, loc)
			}
		})
	}
}
