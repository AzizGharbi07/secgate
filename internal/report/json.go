package report

import (
	"encoding/json"

	"github.com/AzizGharbi07/secgate/internal/model"
)

// RenderJSON marshals a ScanReport as indented JSON.
func RenderJSON(r *model.ScanReport) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteJSON writes the JSON report to path.
func WriteJSON(r *model.ScanReport, path string) error {
	data, err := RenderJSON(r)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}
