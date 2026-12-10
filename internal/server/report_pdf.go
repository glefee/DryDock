package server

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"net/http"
	"time"

	"drydock/internal/api"
	"drydock/internal/pdfreport"
	"drydock/internal/store"
)

func (h *handlers) GetReportPdf(ctx context.Context, request api.GetReportPdfRequestObject) (api.GetReportPdfResponseObject, error) {
	location := time.UTC
	if tz := request.Params.Tz; tz != nil && *tz != "" {
		if !zoneName(*tz) {
			return nil, fail(http.StatusBadRequest, "bad_request", "unknown time zone")
		}
		location, _ = time.LoadLocation(*tz)
	}
	language := "en"
	if request.Params.Lang != nil {
		language = string(*request.Params.Lang)
	}
	r, err := h.db.Report(ctx, request.ReportId)
	if err != nil {
		return nil, storeFailure(err)
	}
	// An archived machine keeps its reports; the document then says less about it.
	m, err := h.db.Machine(ctx, r.MachineID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	var b bytes.Buffer
	in := pdfreport.Input{Report: r, Machine: m, Language: language, Location: location, GeneratedAt: time.Now(), GeneratedBy: caller(ctx).Label(), Version: h.version}
	if err := pdfreport.Render(&b, in); err != nil {
		return nil, err
	}
	event := h.event(ctx, "report.export", r.MachineName)
	event.Detail = map[string]string{"report": r.ID.String(), "language": language}
	h.audit(ctx, event)
	name := mime.FormatMediaType("attachment", map[string]string{"filename": "drydock-" + r.MachineName + "-" + r.FinishedAt.UTC().Format("20060102-1504") + ".pdf"})
	return api.GetReportPdf200ApplicationpdfResponse{Body: &b, ContentLength: int64(b.Len()), Headers: api.GetReportPdf200ResponseHeaders{ContentDisposition: &name}}, nil
}
