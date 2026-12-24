package fake

import (
	"testing"

	"github.com/maxwellplanckcd-beep/Secure_Gateway/internal/dataplane/dptest"
)

func TestConformance(t *testing.T) { dptest.Run(t, New()) }
