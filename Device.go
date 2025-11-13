package itunes

import (
	. "github.com/kane601/go-tools/log"
	"github.com/kane601/idevice-go"
)

type IDevice struct {
	d idevice.Device
}

type IOSDeviceInfo struct {
	DeviceName     interface{}
	Identifier     interface{}
	BuildVersion   interface{}
	ProductName    interface{}
	ProductType    interface{}
	ProductVersion interface{}
	SerialNumber   interface{}
}

func NewIDevice(udid string) *IDevice {
	usbmux, err := idevice.NewUsbmux()
	if err != nil {
		LogErrorln("usbmux error,", err)
		return nil
	}

	d, err := usbmux.LookupDevice(udid)
	if err != nil {
		LogErrorln("usbmux lookup device error,", err)
		return nil
	}

	return &IDevice{d}
}

func (self *IDevice) DeviceInfo() (IOSDeviceInfo, error) {
	v, err := self.d.GetValue("", "")
	if err != nil {
		return IOSDeviceInfo{}, err
	}
	// sn := self.d.DeviceCopyValue("", "SerialNumber")
	sn, err := self.d.GetValueAdvance("", "SerialNumber")
	if err != nil {
		sn = ""
	}
	info := v.(map[string]interface{})
	return IOSDeviceInfo{
		DeviceName:     info["DeviceName"],
		Identifier:     info["UniqueDeviceID"],
		BuildVersion:   info["BuildVersion"],
		ProductName:    info["ProductName"],
		ProductType:    info["ProductType"],
		ProductVersion: info["ProductVersion"],
		SerialNumber:   sn,
	}, nil
}
